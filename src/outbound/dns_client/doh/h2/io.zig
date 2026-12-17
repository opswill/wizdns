// Non-blocking TLS/HTTP2 I/O driver for DoH/2 client connections.

const protocol_error = @import("../../../../platform/mod.zig").bindings.protocol_error;
const nghttp2 = @import("../../../../platform/mod.zig").bindings.http2;
const compat_time = @import("../../../../platform/mod.zig").compat.time;
const doh2_stream = @import("stream.zig");

const MAX_PENDING_SEND_BYTES: usize = 4 * 1024 * 1024;
const HTTP2_READ_BUFFER_BYTES: usize = 16 * 1024;
const HTTP2_SEND_BATCH_TARGET_BYTES: usize = 64 * 1024;

pub fn Handler(comptime Client: type) type {
    return struct {
        pub fn driveConnectionOnce(self: *Client, readable: bool, writable: bool) !void {
            const continuation = self.io_continuation;
            self.io_continuation = false;
            self.io_turn_remaining = 32;
            const session = self.session orelse return error.ProtocolHandlerNotInitialized;
            var tls_session = &self.tls_session.?;

            // Service readable TLS records (including read-side WANT_WRITE resumes) before flushing output.
            const buffered_plaintext = tls_session.hasPendingPlaintext();
            const read_wants_write = self.pending_io_wait == .write and writable;
            const should_drive_read_first = self.pending_io_wait == .read or read_wants_write or (readable and !writable) or buffered_plaintext or continuation;

            if (should_drive_read_first) {
                try driveReadableOnce(self, session, tls_session);
            }

            try driveWritableOnce(self, session, tls_session);

            // Consume already available input without another poll round.
            if (!should_drive_read_first and (readable or (self.pending_io_wait == .write and writable) or tls_session.hasPendingPlaintext())) {
                try driveReadableOnce(self, session, tls_session);
            }
        }

        fn fillPendingSendFromNghttp2(self: *Client, session: *nghttp2.nghttp2_session) !void {
            while (self.pending_send.items.len < HTTP2_SEND_BATCH_TARGET_BYTES) {
                var out_ptr_opt: ?[*]const u8 = null;
                const out_len = nghttp2.nghttp2_session_mem_send2(session, &out_ptr_opt);
                if (out_len < 0) return self.callback_error orelse protocol_error.fromCode(.http2, out_len, error.Nghttp2SessionSendFailed);
                if (out_len == 0) return;

                const out_ptr = out_ptr_opt orelse return error.Nghttp2SessionSendFailed;
                const chunk = out_ptr[0..@as(usize, @intCast(out_len))];
                if (chunk.len > MAX_PENDING_SEND_BYTES -| self.pending_send.items.len) {
                    return error.PendingSendBufferExceeded;
                }
                try self.pending_send.appendSlice(self.allocator, chunk);
            }
        }

        fn driveWritableOnce(self: *Client, session: *nghttp2.nghttp2_session, tls_session: anytype) !void {
            while (true) {
                if (self.io_turn_remaining == 0) {
                    self.io_continuation = true;
                    return;
                }
                self.io_turn_remaining -= 1;
                if (self.pending_send_off >= self.pending_send.items.len) {
                    doh2_stream.clearOrFreeBuffer(&self.pending_send, self.allocator, doh2_stream.PENDING_SEND_RETAIN_BYTES);
                    self.pending_send_off = 0;
                    try fillPendingSendFromNghttp2(self, session);
                    if (self.pending_send.items.len == 0) return;
                }

                const n = tls_session.write(self.pending_send.items[self.pending_send_off..]) catch |err| {
                    if (err == error.WouldBlockRead) {
                        self.pending_write_wait = .read;
                        return;
                    }
                    if (err == error.WouldBlockWrite) {
                        self.pending_write_wait = .write;
                        return;
                    }
                    return err;
                };
                if (n == 0) return error.ConnectionClosed;
                self.pending_write_wait = .none;
                self.last_used_ns = compat_time.monotonicNs();
                self.pending_send_off += n;
                if (self.pending_send_off < self.pending_send.items.len) {
                    self.io_continuation = true;
                    return;
                }
            }
        }

        fn driveReadableOnce(self: *Client, session: *nghttp2.nghttp2_session, tls_session: anytype) !void {
            while (true) {
                if (self.io_turn_remaining == 0) {
                    self.io_continuation = true;
                    return;
                }
                self.io_turn_remaining -= 1;
                // TLS readiness, not nghttp2 want_read, determines whether input can progress.
                var buf: [HTTP2_READ_BUFFER_BYTES]u8 = undefined;
                const n = tls_session.read(&buf) catch |err| {
                    if (err == error.WouldBlockRead) {
                        self.pending_io_wait = .read;
                        return;
                    }
                    if (err == error.WouldBlockWrite) {
                        self.pending_io_wait = .write;
                        return;
                    }
                    return err;
                };
                if (n == 0) return error.ConnectionClosed;

                const consumed = nghttp2.nghttp2_session_mem_recv2(session, buf[0..n].ptr, n);
                if (consumed < 0) return self.callback_error orelse protocol_error.fromCode(.http2, consumed, error.Nghttp2SessionMemRecvFailed);
                self.pending_io_wait = .none;
                self.last_used_ns = compat_time.monotonicNs();

                // Flush control frames generated by received SETTINGS, HEADERS or DATA.
                try driveWritableOnce(self, session, tls_session);

                // SSL_pending does not include unread encrypted records; drain to WANT_READ/WRITE.
            }
        }
    };
}
