// HTTP/2 pending ciphertext send helpers.

const std = @import("std");
const platform = @import("../../../platform/mod.zig");
const TLSSession = @import("../../../transport/tls/context.zig").TLSSession;
const policy_mod = @import("policy.zig");

const nghttp2 = platform.bindings.http2;

pub fn flushPendingCiphertext(
    tls_session: *TLSSession,
    pending_send: *std.ArrayList(u8),
    pending_send_off: *usize,
    wait_state: *policy_mod.PendingSendWait,
) !void {
    while (pending_send_off.* < pending_send.items.len) {
        const n = tls_session.write(pending_send.items[pending_send_off.*..]) catch |err| switch (err) {
            error.WouldBlockRead => {
                wait_state.* = .read;
                return;
            },
            error.WouldBlockWrite => {
                wait_state.* = .write;
                return;
            },
            else => return err,
        };

        if (n == 0) return error.BrokenPipe;
        pending_send_off.* += n;
    }

    // HTTP/2 发送改为事件驱动后，这里只保留“尚未写完”的 TLS 明文片段。
    // 一旦全部刷出，立即清空缓冲，避免把单个连接长期卡在 arena 增长上。
    pending_send.clearRetainingCapacity();
    pending_send_off.* = 0;
    wait_state.* = .none;
}

pub fn fillPendingSendFromNghttp2(
    send_allocator: std.mem.Allocator,
    pending_send: *std.ArrayList(u8),
    session: ?*nghttp2.nghttp2_session,
) !void {
    while (pending_send.items.len < policy_mod.SEND_BATCH_TARGET_BYTES) {
        var data_ptr: ?[*]const u8 = null;
        const n = nghttp2.nghttp2_session_mem_send2(session, &data_ptr);
        if (n < 0) return error.Http2SendFailed;
        if (n == 0 or data_ptr == null) return;

        const frame_bytes = data_ptr.?[0..@intCast(n)];
        if (frame_bytes.len > policy_mod.MAX_PENDING_SEND_BYTES -| pending_send.items.len) {
            return error.Http2PendingSendBufferLimitExceeded;
        }
        try pending_send.appendSlice(send_allocator, frame_bytes);
    }
}

pub fn flushSendNonBlocking(
    tls_session: *TLSSession,
    send_allocator: std.mem.Allocator,
    pending_send: *std.ArrayList(u8),
    pending_send_off: *usize,
    wait_state: *policy_mod.PendingSendWait,
    session: ?*nghttp2.nghttp2_session,
) !void {
    try flushPendingCiphertext(tls_session, pending_send, pending_send_off, wait_state);
    if (pending_send_off.* < pending_send.items.len) return;

    while (true) {
        try fillPendingSendFromNghttp2(send_allocator, pending_send, session);
        if (pending_send.items.len == 0) {
            wait_state.* = .none;
            return;
        }

        try flushPendingCiphertext(tls_session, pending_send, pending_send_off, wait_state);
        if (pending_send_off.* < pending_send.items.len) return;
    }
}
