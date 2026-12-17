// Outbound stream shutdown frees protocol state while the native owner retires sockets.
const std = @import("std");
const wizdns = @import("wizdns");
const clients = wizdns.internals.outbound.dns_client;
const compat = wizdns.platform.compat;
const owner = wizdns.runtime.owner_loop;
const tls = wizdns.internals.transport.tls.context;
const TcpPair = @import("../../../support/core/tcp_pair.zig").TcpPair;
const Loop = owner.OwnerLoop(compat.events.Backend, void);

const Retirement = struct {
    loop: *Loop,
    fd: compat.socket.socket_t,
    watch: ?owner.WatchId,
    calls: usize = 0,
    failure: ?anyerror = null,

    fn retire(context: *anyopaque, fd: compat.socket.socket_t) bool {
        const self: *Retirement = @ptrCast(@alignCast(context));
        self.calls += 1;
        if (fd != self.fd) self.failure = error.UnexpectedSocket;
        const watch = self.watch orelse return false;
        self.loop.closeSocket(watch) catch |err| {
            self.failure = err;
        };
        return true;
    }
};

fn checkRetirement(comptime Driver: type, adopt: bool) !void {
    const allocator = std.testing.allocator;
    const tcp = Driver == clients.tcp.TcpAsyncDriver;
    const dot = Driver == clients.dot.DotAsyncDriver;
    const config: clients.protocol.ProtocolConfig = .{
        .protocol = if (tcp) .tcp else if (dot) .dot else if (Driver == clients.doh1_driver.Doh1AsyncDriver) .doh1 else .doh2,
        .request_capacity = 8,
        .address = "127.0.0.1",
        .port = 443,
        .tls_config = if (tcp) null else .{ .insecure_skip_verify = true },
    };
    var loop = try Loop.init(allocator, 1, 1);
    defer loop.deinit();
    const object = try loop.createObject();
    defer loop.releaseObject(object) catch unreachable;
    const driver = if (tcp or dot) try Driver.init(allocator, config) else try Driver.init(std.testing.io, allocator, config);
    const api = driver.asDriver();
    var driver_live = true;
    defer if (driver_live) api.deinit();
    const pair = try TcpPair.init();
    defer compat.socket.close(pair.peer);
    var retirement: Retirement = .{ .loop = &loop, .fd = pair.local, .watch = null };
    try api.bindRetirement(.{ .context = &retirement, .retire_fn = Retirement.retire });
    const client = if (tcp or dot) driver else &driver.client;
    client.socket_fd = pair.local;
    client.last_used_ns = 0;
    if (!dot) client.connected = true;
    if (!tcp) {
        client.phase = .active;
        client.tls_session = try tls.TLSSession.init(&client.tls_ctx.?, pair.local, "localhost");
    }
    const watch = if (adopt) try loop.adoptSocket(object, pair.local) else null;
    if (watch) |id| try loop.setInterest(id, .{ .read = true });
    _ = loop.nextReady();
    retirement.watch = watch;
    const deadline = api.nextDeadlineNs() orelse return error.MissingIdleDeadline;
    var out: std.ArrayList(clients.async_driver.QueryResponse) = .empty;
    defer out.deinit(allocator);
    try api.onTimeout(deadline, allocator, &out);
    try std.testing.expect(client.socket_fd == null);
    if (!tcp) try std.testing.expect(client.tls_session == null);
    try std.testing.expect(api.pollFd() == null);
    try std.testing.expectEqual(@as(usize, 1), retirement.calls);
    try std.testing.expect(retirement.failure == null);
    // Repeated idle cleanup and final destruction must not retire the same fd again.
    try api.onTimeout(deadline, allocator, &out);
    api.deinit();
    driver_live = false;
    try std.testing.expectEqual(@as(usize, 1), retirement.calls);
    try std.testing.expectEqual(@as(usize, 0), out.items.len);

    if (watch) |id| {
        // Protocol/TLS destruction cannot physically close a registered socket.
        try std.testing.expectEqual(@as(usize, 1), try compat.net.send(pair.local, "x", 0));
        try compat.net.waitReadable(pair.peer, 1000);
        var byte: [1]u8 = undefined;
        try std.testing.expectEqual(@as(usize, 1), try compat.net.recv(pair.peer, &byte, 0));
        try std.testing.expectEqual(@as(u8, 'x'), byte[0]);
        var closed = false;
        for (0..20) |_| {
            _ = try loop.wait(100);
            while (loop.nextReady()) |_| {}
            while (try loop.nextWatchEvent(object)) |event| {
                try std.testing.expectEqual(id, event.id);
                try std.testing.expect(event.result == .closed);
                try std.testing.expect(!closed);
                closed = true;
            }
            if (closed) break;
        }
        try std.testing.expect(closed);
        try std.testing.expectEqual(@as(usize, 0), loop.watch_count);
    }
    // Both native completion and refusal of an unadopted fd must physically close it.
    try compat.net.waitReadable(pair.peer, 1000);
    var byte: [1]u8 = undefined;
    try std.testing.expectEqual(@as(usize, 0), try compat.net.recv(pair.peer, &byte, 0));
}

test "stream retirement: native owner closes TCP DoT H1 H2 after protocol destruction" {
    inline for (.{ clients.tcp.TcpAsyncDriver, clients.dot.DotAsyncDriver, clients.doh1_driver.Doh1AsyncDriver, clients.doh2_driver.DohAsyncDriver }) |Driver| {
        try checkRetirement(Driver, true);
    }
}

test "stream retirement: owner refusal closes unadopted sockets exactly once" {
    inline for (.{ clients.tcp.TcpAsyncDriver, clients.dot.DotAsyncDriver, clients.doh1_driver.Doh1AsyncDriver, clients.doh2_driver.DohAsyncDriver }) |Driver| {
        try checkRetirement(Driver, false);
    }
}
