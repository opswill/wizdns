// ingress/dns_stream/length_prefixed.zig - DNS stream length-prefixed I/O helpers

const std = @import("std");
const logger = @import("../../observability/logger.zig");
const runtime_common = @import("../../runtime/listener/mod.zig");
const stream_connection = @import("../../runtime/listener/stream_connection.zig");
const response_body_mod = @import("../../runtime/response_body.zig");
const stream_io = @import("../../transport/io/stream.zig");
const dns_framing = @import("../../wire/dns/mod.zig").framing;

const ResponseBody = response_body_mod.ResponseBody;
const QUERY_BUFFER_RETAIN_BYTES: usize = 4096;
const COALESCE_WRITE_MAX_BODY_BYTES: usize = 4096;

pub const Input = struct {
    bytes: [4096]u8 = undefined,
    start: usize = 0,
    end: usize = 0,

    pub fn hasBuffered(self: *const Input) bool {
        return self.start != self.end;
    }

    pub fn read(self: *Input, conn: anytype, target: []u8, comptime read_fn: anytype) !usize {
        if (!self.hasBuffered()) {
            self.start = 0;
            self.end = 0;
            if (target.len >= self.bytes.len) return read_fn(conn, target);
            self.end = try read_fn(conn, &self.bytes);
        }
        const count = @min(target.len, self.end - self.start);
        @memcpy(target[0..count], self.bytes[self.start..][0..count]);
        self.start += count;
        return count;
    }
};

fn ensureReusableQueryBuffer(allocator: std.mem.Allocator, buffer: *?[]u8, required_len: usize) ![]u8 {
    if (buffer.*) |existing| {
        if (existing.len >= required_len) {
            // Shrink oversized buffers after a large frame so idle connections do not pin 64 KiB.
            if (existing.len > QUERY_BUFFER_RETAIN_BYTES and required_len <= QUERY_BUFFER_RETAIN_BYTES) {
                if (allocator.alloc(u8, required_len)) |shrunk| {
                    buffer.* = shrunk;
                    allocator.free(existing);
                    return shrunk;
                } else |_| {}
            }
            return existing[0..required_len];
        }

        const new_buf = try allocator.alloc(u8, required_len);
        const old_buf = existing;
        buffer.* = new_buf;
        allocator.free(old_buf);
        return new_buf;
    }

    const new_buf = try allocator.alloc(u8, required_len);
    buffer.* = new_buf;
    return new_buf;
}

pub fn beginLengthPrefixedResponseBody(
    comptime Conn: type,
    conn: *Conn,
    body: *ResponseBody,
    deadline_ns: u64,
) !void {
    const body_slice = body.slice();
    var response_prefix: [dns_framing.LENGTH_PREFIX_BYTES]u8 = undefined;
    dns_framing.writeLengthPrefix(response_prefix[0..], body_slice.len) catch |err| switch (err) {
        error.PayloadTooLarge => return error.ResponseTooLarge,
        else => return err,
    };

    conn.cleanupResponse();
    conn.response_prefix = response_prefix;
    conn.response_prefix_off = 0;
    conn.response_body_owner = ResponseBody.moveFrom(body);
    conn.response_body = conn.response_body_owner.slice();
    conn.response_body_off = 0;
    conn.phase = .writing;
    conn.deadline_ns = deadline_ns;
    conn.setWriteInterest();
}

pub inline fn beginAsyncQueryWait(
    poller: anytype,
    conn: anytype,
    comptime update_fn: anytype,
    comptime close_fn: anytype,
) bool {
    _ = conn.query_refs.fetchAdd(1, .acq_rel);
    conn.phase = .waiting_query;
    conn.deadline_ns = null;
    update_fn(poller, conn) catch {
        rollbackAsyncQueryWait(poller, conn);
        close_fn(poller, conn, .internal_error, "更新等待查询状态失败");
        return false;
    };
    return true;
}

pub inline fn rollbackAsyncQueryWait(_: anytype, conn: anytype) void {
    _ = conn.query_refs.fetchSub(1, .acq_rel);
}

pub inline fn finishAsyncQueryWait(poller: anytype, conn: anytype) void {
    rollbackAsyncQueryWait(poller, conn);
}

pub inline fn resumeLengthPrefixedReadAfterDrop(
    poller: anytype,
    conn: anytype,
    comptime update_fn: anytype,
    comptime close_fn: anytype,
) void {
    conn.phase = .reading_len;
    conn.deadline_ns = runtime_common.deadline.afterMs(stream_io.LISTENER_IDLE_TIMEOUT_MS);
    conn.setReadInterest();
    update_fn(poller, conn) catch close_fn(poller, conn, .internal_error, "更新读事件失败");
}

fn noteReadWouldBlock(conn: anytype, poller: anytype, comptime update_fn: anytype, comptime close_fn: anytype, reason: []const u8) void {
    conn.setReadInterest();
    update_fn(poller, conn) catch close_fn(poller, conn, .internal_error, reason);
}

fn noteWriteWouldBlock(conn: anytype, poller: anytype, comptime update_fn: anytype, comptime close_fn: anytype, reason: []const u8) void {
    conn.setWriteInterest();
    update_fn(poller, conn) catch close_fn(poller, conn, .internal_error, reason);
}

const BlockDisposition = enum {
    none,
    read,
    write,
};

fn classifyReadBlock(err_any: anyerror) BlockDisposition {
    return switch (err_any) {
        error.WouldBlock, error.WouldBlockRead => .read,
        error.WouldBlockWrite => .write,
        else => .none,
    };
}

fn classifyWriteBlock(err_any: anyerror) BlockDisposition {
    return switch (err_any) {
        error.WouldBlock, error.WouldBlockWrite => .write,
        error.WouldBlockRead => .read,
        else => .none,
    };
}

pub fn driveLengthPrefixedReadable(
    comptime Poller: type,
    comptime Conn: type,
    poller: *Poller,
    conn: *Conn,
    comptime read_fn: anytype,
    comptime submit_query_fn: anytype,
    comptime update_fn: anytype,
    comptime close_fn: anytype,
) bool {
    while (!conn.closed.load(.acquire)) {
        if (conn.phase == .reading_len) {
            const target = conn.len_buf[conn.len_off..];
            const n = conn.input.read(conn, target, read_fn) catch |err| {
                const err_any: anyerror = err;
                if (err_any == error.Interrupted) continue;
                switch (classifyReadBlock(err_any)) {
                    .read => {
                        noteReadWouldBlock(conn, poller, update_fn, close_fn, "更新读事件失败");
                        return false;
                    },
                    .write => {
                        noteWriteWouldBlock(conn, poller, update_fn, close_fn, "更新写事件失败");
                        return false;
                    },
                    .none => {},
                }
                close_fn(poller, conn, .read_error, @errorName(err_any));
                return false;
            };
            if (n == 0) {
                close_fn(poller, conn, .peer_eof, "对端 EOF");
                return false;
            }

            conn.len_off += n;
            conn.deadline_ns = runtime_common.deadline.afterMs(stream_io.LISTENER_IDLE_TIMEOUT_MS);
            if (conn.len_off < conn.len_buf.len) continue;

            conn.query_len = dns_framing.readLengthPrefix(conn.len_buf[0..]) catch {
                close_fn(poller, conn, .protocol_error, "无效的查询长度前缀");
                return false;
            };
            conn.len_off = 0;
            if (conn.query_len < dns_framing.HEADER_BYTES) {
                close_fn(poller, conn, .protocol_error, "无效的查询长度");
                return false;
            }

            _ = ensureReusableQueryBuffer(conn.allocator, &conn.query_buf, conn.query_len) catch {
                close_fn(poller, conn, .internal_error, "分配查询缓冲失败");
                return false;
            };
            conn.query_off = 0;
            conn.phase = .reading_body;
            continue;
        }
        if (conn.phase == .reading_body) {
            const query_buf = conn.query_buf orelse {
                close_fn(poller, conn, .internal_error, "查询缓冲缺失");
                return false;
            };

            const n = conn.input.read(conn, query_buf[conn.query_off..conn.query_len], read_fn) catch |err| {
                const err_any: anyerror = err;
                if (err_any == error.Interrupted) continue;
                switch (classifyReadBlock(err_any)) {
                    .read => {
                        noteReadWouldBlock(conn, poller, update_fn, close_fn, "更新读事件失败");
                        return false;
                    },
                    .write => {
                        noteWriteWouldBlock(conn, poller, update_fn, close_fn, "更新写事件失败");
                        return false;
                    },
                    .none => {},
                }
                close_fn(poller, conn, .read_error, @errorName(err_any));
                return false;
            };
            if (n == 0) {
                close_fn(poller, conn, .peer_eof, "对端 EOF");
                return false;
            }

            conn.query_off += n;
            conn.deadline_ns = runtime_common.deadline.afterMs(stream_io.LISTENER_IDLE_TIMEOUT_MS);
            if (conn.query_off < conn.query_len) continue;

            submit_query_fn(poller, conn);
            return true;
        }
        return false;
    }
    return false;
}

pub fn driveLengthPrefixedWritable(
    comptime Poller: type,
    comptime Conn: type,
    poller: *Poller,
    conn: *Conn,
    scope: []const u8,
    protocol_label: []const u8,
    comptime write_fn: anytype,
    comptime update_fn: anytype,
    comptime close_fn: anytype,
) void {
    while (!conn.closed.load(.acquire)) {
        if (conn.phase != .writing) return;

        // Coalesce 2-byte prefix + small DNS body into one send/TLS record.
        if (conn.response_prefix_off < conn.response_prefix.len and conn.response_body.len <= COALESCE_WRITE_MAX_BODY_BYTES) {
            var coalesced: [dns_framing.LENGTH_PREFIX_BYTES + COALESCE_WRITE_MAX_BODY_BYTES]u8 = undefined;
            const prefix_rem = conn.response_prefix[conn.response_prefix_off..];
            @memcpy(coalesced[0..prefix_rem.len], prefix_rem);
            @memcpy(coalesced[prefix_rem.len .. prefix_rem.len + conn.response_body.len], conn.response_body);
            const total_len = prefix_rem.len + conn.response_body.len;
            const n = write_fn(conn, coalesced[0..total_len]) catch |err| {
                const err_any: anyerror = err;
                if (err_any == error.Interrupted) continue;
                switch (classifyWriteBlock(err_any)) {
                    .write => {
                        noteWriteWouldBlock(conn, poller, update_fn, close_fn, "更新写事件失败");
                        return;
                    },
                    .read => {
                        noteReadWouldBlock(conn, poller, update_fn, close_fn, "更新写阶段读事件失败");
                        return;
                    },
                    .none => {},
                }
                close_fn(poller, conn, .write_error, @errorName(err_any));
                return;
            };
            if (n == 0) {
                close_fn(poller, conn, .write_error, "写入响应失败");
                return;
            }
            if (n <= prefix_rem.len) {
                conn.response_prefix_off += n;
            } else {
                conn.response_prefix_off = conn.response_prefix.len;
                conn.response_body_off = n - prefix_rem.len;
            }
            conn.deadline_ns = runtime_common.deadline.afterMs(stream_io.LISTENER_IDLE_TIMEOUT_MS);
            continue;
        }

        if (conn.response_prefix_off < conn.response_prefix.len) {
            const n = write_fn(conn, conn.response_prefix[conn.response_prefix_off..]) catch |err| {
                const err_any: anyerror = err;
                if (err_any == error.Interrupted) continue;
                switch (classifyWriteBlock(err_any)) {
                    .write => {
                        noteWriteWouldBlock(conn, poller, update_fn, close_fn, "更新写事件失败");
                        return;
                    },
                    .read => {
                        noteReadWouldBlock(conn, poller, update_fn, close_fn, "更新写阶段读事件失败");
                        return;
                    },
                    .none => {},
                }
                close_fn(poller, conn, .write_error, @errorName(err_any));
                return;
            };
            if (n == 0) {
                close_fn(poller, conn, .write_error, "写入响应前缀失败");
                return;
            }
            conn.response_prefix_off += n;
            conn.deadline_ns = runtime_common.deadline.afterMs(stream_io.LISTENER_IDLE_TIMEOUT_MS);
            continue;
        }

        if (conn.response_body_off < conn.response_body.len) {
            const n = write_fn(conn, conn.response_body[conn.response_body_off..]) catch |err| {
                const err_any: anyerror = err;
                if (err_any == error.Interrupted) continue;
                switch (classifyWriteBlock(err_any)) {
                    .write => {
                        noteWriteWouldBlock(conn, poller, update_fn, close_fn, "更新写事件失败");
                        return;
                    },
                    .read => {
                        noteReadWouldBlock(conn, poller, update_fn, close_fn, "更新写阶段读事件失败");
                        return;
                    },
                    .none => {},
                }
                close_fn(poller, conn, .write_error, @errorName(err_any));
                return;
            };
            if (n == 0) {
                close_fn(poller, conn, .write_error, "写入响应体失败");
                return;
            }
            conn.response_body_off += n;
            conn.deadline_ns = runtime_common.deadline.afterMs(stream_io.LISTENER_IDLE_TIMEOUT_MS);
            continue;
        }

        logger.debugWithId(scope, &conn.current_request_id, "发送响应: protocol={s} bytes={d}", .{ protocol_label, conn.response_body.len });
        conn.cleanupResponse();
        conn.phase = .reading_len;
        conn.deadline_ns = runtime_common.deadline.afterMs(stream_io.LISTENER_IDLE_TIMEOUT_MS);
        conn.setReadInterest();
        update_fn(poller, conn) catch close_fn(poller, conn, .internal_error, "更新读事件失败");
        return;
    }
}

pub const StreamCloseReason = stream_connection.StreamCloseReason;
