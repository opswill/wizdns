// Cross-platform reliable nonblocking poll wakeup channel.

const std = @import("std");
const builtin = @import("builtin");

const socket = @import("socket.zig");
const net = @import("net.zig");
const process = @import("process.zig");
const event_wakeup = @import("event_wakeup.zig");

pub const WakeupSocket = struct {
    const idle: u8 = 0;
    const notified: u8 = 1;
    const dirty: u8 = 2;

    recv_sock: socket.socket_t,
    send_sock: socket.socket_t,
    pending_state: std.atomic.Value(u8) = std.atomic.Value(u8).init(idle),

    pub fn init() !WakeupSocket {
        const pair = try event_wakeup.initSocketPair();
        return .{
            .recv_sock = pair.recv_sock,
            .send_sock = pair.send_sock,
            .pending_state = std.atomic.Value(u8).init(idle),
        };
    }

    pub fn deinit(self: *WakeupSocket) void {
        socket.close(self.recv_sock);
        socket.close(self.send_sock);
    }

    /// Notify after publishing work. The caller must retain this wakeup through
    /// return; unrecoverable send failure terminates the process, never rolls back work.
    pub fn trigger(self: *WakeupSocket) void {
        var current = self.pending_state.load(.seq_cst);
        while (current < dirty) {
            if (self.pending_state.cmpxchgWeak(current, current + 1, .seq_cst, .seq_cst)) |actual| {
                current = actual;
                continue;
            }
            if (current == idle) self.sendWakeByte();
            return;
        }
    }

    // Callers may already have published owned work. A full stream buffer means
    // unread wake bytes are already queued; any other send failure is fatal.
    fn sendWakeByte(self: *WakeupSocket) void {
        const flags: u32 = if (builtin.os.tag != .windows and @hasDecl(std.posix.MSG, "NOSIGNAL"))
            std.posix.MSG.NOSIGNAL
        else
            0;
        const b: [1]u8 = .{1};
        while (true) {
            const sent = net.send(self.send_sock, b[0..], flags) catch |err| switch (err) {
                error.Interrupted => continue,
                error.WouldBlock => return,
                else => process.terminateFailure(),
            };
            if (sent != b.len) process.terminateFailure();
            return;
        }
    }

    /// Owner-thread only. Errors leave the notification state intact; the caller
    /// must stop the owner or terminate if pending references cannot be retired.
    pub fn drain(self: *WakeupSocket) !void {
        var buf: [128]u8 = undefined;
        while (true) {
            const n = net.recv(self.recv_sock, buf[0..], 0) catch |err| {
                if (err == error.WouldBlock) break;
                if (err == error.Interrupted) continue;
                return err;
            };
            if (n == 0) return error.ConnectionClosed;
        }

        const pending = self.pending_state.swap(idle, .seq_cst);
        if (pending == dirty) {
            self.sendWakeByte();
        }
    }
};
