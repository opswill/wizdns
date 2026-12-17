// Test support for dns client runtime.

const std = @import("std");
const wizdns = @import("wizdns");

pub const socket = wizdns.platform.compat.socket;
pub const net = wizdns.platform.compat.net;
pub const dns_resolve = wizdns.platform.compat.dns_resolve;
pub const client_mod = wizdns.internals.outbound.dns_client;
pub const client_factory = client_mod.client;
pub const tls_context = wizdns.internals.transport.tls.context;
pub const transport_io = wizdns.internals.transport.io.stream;
pub const dns = wizdns.wire.dns;
pub const poll = wizdns.platform.compat.poll;
pub const time = wizdns.platform.compat.time;
pub const wakeup = wizdns.platform.compat.wakeup;
pub const buildDnsQuery = @import("../../support/dns/dns_helpers.zig").buildDnsQuery;

pub const tlsHandshakeServer = transport_io.tlsHandshakeServer;
pub const tlsReadExact = transport_io.tlsReadExact;
pub const sendAll = net.sendAll;
pub const recvExact = net.recvExact;

pub fn connectLoopbackTcp(port: u16, timeout_ms: u64, receive_bytes: ?usize) !socket.socket_t {
    const fd = try socket.socketNonBlockingCloseOnExec(socket.AF.INET, socket.SOCK.STREAM, socket.IPPROTO.TCP);
    errdefer socket.close(fd);
    if (receive_bytes) |bytes| try socket.setRecvBufferBytes(fd, bytes);
    const dest = dns_resolve.initIp4(.{ 127, 0, 0, 1 }, port);
    socket.connect(fd, dest.sockaddrConst(), dest.getOsSockLen()) catch |err| switch (err) {
        error.WouldBlock, error.Interrupted => {},
        else => return err,
    };
    try net.waitConnect(fd, net.makeDeadlineNs(timeout_ms));
    return fd;
}

pub fn waitSocketOrStop(
    fd: socket.socket_t,
    events: u32,
    wake_fd: socket.socket_t,
    stop: *const std.atomic.Value(bool),
    deadline_ns: ?u64,
) !void {
    while (true) {
        if (stop.load(.seq_cst)) return error.Canceled;
        const timeout_ms: i32 = if (deadline_ns != null) try net.remainingMs(deadline_ns) else -1;
        var fds = [_]poll.pollfd{
            .{ .fd = fd, .events = @intCast(events), .revents = 0 },
            .{ .fd = wake_fd, .events = @intCast(poll.POLL.IN), .revents = 0 },
        };
        const ready = try poll.poll(&fds, timeout_ms);
        if (stop.load(.seq_cst) or fds[1].revents != 0) return error.Canceled;
        if (ready == 0) return error.Timeout;
        if (fds[0].revents != 0) return;
    }
}

pub fn recvExactOrStop(
    fd: socket.socket_t,
    buf: []u8,
    wake_fd: socket.socket_t,
    stop: *const std.atomic.Value(bool),
    deadline_ns: ?u64,
) !void {
    var off: usize = 0;
    while (off < buf.len) {
        try waitSocketOrStop(fd, @intCast(poll.POLL.IN), wake_fd, stop, deadline_ns);
        const n = net.recv(fd, buf[off..], 0) catch |err| switch (err) {
            error.WouldBlock, error.Interrupted => continue,
            else => return err,
        };
        if (n == 0) return error.EndOfStream;
        off += n;
    }
}

pub fn tlsReadExactOrStop(
    session: *tls_context.TLSSession,
    buf: []u8,
    wake_fd: socket.socket_t,
    stop: *const std.atomic.Value(bool),
    deadline_ns: ?u64,
) !void {
    var off: usize = 0;
    while (off < buf.len) {
        if (stop.load(.seq_cst)) return error.Canceled;
        _ = try net.remainingMs(deadline_ns);
        const n = session.read(buf[off..]) catch |err| switch (err) {
            error.WouldBlockRead => {
                try waitSocketOrStop(session.socket_fd, @intCast(poll.POLL.IN), wake_fd, stop, deadline_ns);
                continue;
            },
            error.WouldBlockWrite => {
                try waitSocketOrStop(session.socket_fd, @intCast(poll.POLL.OUT), wake_fd, stop, deadline_ns);
                continue;
            },
            else => return err,
        };
        if (n == 0) return error.EndOfStream;
        off += n;
    }
}
