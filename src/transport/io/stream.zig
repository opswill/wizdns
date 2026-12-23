// Blocking TLS handshake and stream read/write helpers plus shared listener timeout constants.

const platform = @import("../../platform/mod.zig");
const TLSSession = @import("../tls/context.zig").TLSSession;

const compat_net = platform.compat.net;

pub const LISTENER_HANDSHAKE_TIMEOUT_MS: u64 = 10_000;
pub const LISTENER_IDLE_TIMEOUT_MS: u64 = 15_000;

// A TLS read can require a write and vice versa. Preserve the original deadline.
pub fn waitForTlsIo(session: *TLSSession, err: anyerror, deadline_ns: ?u64) !void {
    switch (err) {
        error.WouldBlockRead => try compat_net.waitReadable(session.socket_fd, try compat_net.remainingMs(deadline_ns)),
        error.WouldBlockWrite => try compat_net.waitWritable(session.socket_fd, try compat_net.remainingMs(deadline_ns)),
        else => return err,
    }
}

fn tlsHandshake(session: *TLSSession, timeout_ms: u64, comptime step_fn: fn (*TLSSession) anyerror!void) !void {
    const deadline_ns = compat_net.makeDeadlineNs(timeout_ms);
    while (true) {
        step_fn(session) catch |err| {
            try waitForTlsIo(session, err, deadline_ns);
            continue;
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
    var off: usize = 0;
    while (off < data.len) {
        const n = session.write(data[off..]) catch |err| {
            try waitForTlsIo(session, err, deadline_ns);
            continue;
        };
        if (n == 0) return error.BrokenPipe;
        off += n;
    }
}

pub fn tlsReadExact(session: *TLSSession, buf: []u8, deadline_ns: ?u64) !void {
    var off: usize = 0;
    while (off < buf.len) {
        _ = try compat_net.remainingMs(deadline_ns);
        const n = session.read(buf[off..]) catch |err| {
            try waitForTlsIo(session, err, deadline_ns);
            continue;
        };
        if (n == 0) return error.EndOfStream;
        off += n;
    }
}
