// Blocking TLS handshake and stream read/write helpers plus shared listener timeout constants.

const platform = @import("../../platform/mod.zig");
const TLSSession = @import("../tls/context.zig").TLSSession;

const compat_poll = platform.compat.poll;
const compat_net = platform.compat.net;

// 监听器 I/O 超时统一配置，供 TCP/DoT 等 stream listener 复用。
pub const LISTENER_HANDSHAKE_TIMEOUT_MS: u64 = 10_000;
pub const LISTENER_IDLE_TIMEOUT_MS: u64 = 15_000;

fn tlsHandshake(session: *TLSSession, timeout_ms: u64, comptime step_fn: fn (*TLSSession) anyerror!void) !void {
    const deadline_ns = compat_net.makeDeadlineNs(timeout_ms);
    const ev_read: u32 = @as(u32, @intCast(compat_poll.POLL.IN));
    const ev_write: u32 = @as(u32, @intCast(compat_poll.POLL.OUT));

    while (true) {
        step_fn(session) catch |err| switch (err) {
            error.WouldBlockRead => {
                try compat_net.waitSocketUntil(session.socket_fd, ev_read, deadline_ns);
                continue;
            },
            error.WouldBlockWrite => {
                try compat_net.waitSocketUntil(session.socket_fd, ev_write, deadline_ns);
                continue;
            },
            else => return err,
        };
        return;
    }
}

pub fn tlsHandshakeClient(session: *TLSSession, timeout_ms: u64) !void {
    return tlsHandshake(session, timeout_ms, TLSSession.connect);
}

pub fn tlsHandshakeServer(session: *TLSSession, timeout_ms: u64) !void {
    return tlsHandshake(session, timeout_ms, TLSSession.accept);
}

pub fn tlsWriteAll(session: *TLSSession, data: []const u8, timeout_ms: u64) !void {
    const deadline_ns = compat_net.makeDeadlineNs(timeout_ms);
    const ev_read: u32 = @as(u32, @intCast(compat_poll.POLL.IN));
    const ev_write: u32 = @as(u32, @intCast(compat_poll.POLL.OUT));

    var off: usize = 0;
    while (off < data.len) {
        const n = session.write(data[off..]) catch |err| switch (err) {
            error.WouldBlockRead => {
                try compat_net.waitSocketUntil(session.socket_fd, ev_read, deadline_ns);
                continue;
            },
            error.WouldBlockWrite => {
                try compat_net.waitSocketUntil(session.socket_fd, ev_write, deadline_ns);
                continue;
            },
            else => return err,
        };
        if (n == 0) return error.BrokenPipe;
        off += n;
    }
}

pub fn tlsReadExact(session: *TLSSession, buf: []u8, deadline_ns: ?u64) !void {
    const ev_read: u32 = @as(u32, @intCast(compat_poll.POLL.IN));
    const ev_write: u32 = @as(u32, @intCast(compat_poll.POLL.OUT));

    var off: usize = 0;
    while (off < buf.len) {
        _ = try compat_net.remainingMs(deadline_ns);
        const n = session.read(buf[off..]) catch |err| switch (err) {
            error.WouldBlockRead => {
                try compat_net.waitSocketUntil(session.socket_fd, ev_read, deadline_ns);
                continue;
            },
            error.WouldBlockWrite => {
                try compat_net.waitSocketUntil(session.socket_fd, ev_write, deadline_ns);
                continue;
            },
            else => return err,
        };
        if (n == 0) return error.EndOfStream;
        off += n;
    }
}
