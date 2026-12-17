// Runtime datagram runtime tests.

const std = @import("std");
const wizdns = @import("wizdns");
const ti = wizdns.internals;

const datagram_pool = ti.runtime.listener.datagram_pool;
const datagram_socket = ti.runtime.listener.datagram_socket;
const compat_net = @import("wizdns").platform.compat.net;
const compat_poll = @import("wizdns").platform.compat.poll;
const compat_socket = @import("wizdns").platform.compat.socket;
const compat_time = @import("wizdns").platform.compat.time;
const dns_resolve = @import("wizdns").platform.compat.dns_resolve;

const WAIT_TIMEOUT_MS: i32 = 5_000;

test "runtime.datagram_runtime: receive notifications survive mailbox reuse and flush before target shutdown" {
    const Loop = ti.ingress.quic.connection_owner.Loop;
    const Mailbox = wizdns.runtime.owner_mailbox.Mailbox(usize, noreturn, noreturn, void);
    var failing = std.testing.FailingAllocator.init(std.testing.allocator, .{});
    var first = try Loop.init(failing.allocator(), 1, 1);
    defer first.deinit();
    var second = try Loop.init(failing.allocator(), 1, 1);
    defer second.deinit();
    var boxes: [2]Mailbox = undefined;
    var prepared: usize = 0;
    const loops = [_]*Loop{ &first, &second };
    defer for (boxes[0..prepared], loops[0..prepared]) |*box, loop| {
        box.requestStop(loop) catch unreachable;
        box.deinit();
    };
    for (&boxes) |*box| {
        box.* = try Mailbox.init(failing.allocator(), 1, try wizdns.runtime.owner_mailbox.nextIncarnation());
        prepared += 1;
    }
    var notifications: datagram_socket.ReceiveNotifications = .{};
    var targets = [_]datagram_socket.ReceiveNotifications.Target{
        .{ .queue = &notifications, .waker = &first },
        .{ .queue = &notifications, .waker = &second },
    };
    failing.fail_index = failing.alloc_index;
    failing.resize_fail_index = failing.resize_index;
    for (0..2) |phase| {
        for (0..datagram_socket.RECEIVE_BUDGET) |turn| for (&boxes, &targets, loops) |*box, *target, loop| {
            _ = try box.submit(turn, target);
            var output: [1]Mailbox.Message = undefined;
            try std.testing.expectEqual(1, box.drainTo(&output));
            try std.testing.expectEqual(turn, output[0].payload.submit);
            try box.release(output[0].ticket);
            try std.testing.expect(!try loop.wait(0));
        };
        try std.testing.expectEqual(2, notifications.pending.len);
        if (phase == 1) for (&boxes, loops) |*box, loop| {
            try box.requestStop(loop);
            try std.testing.expect(try loop.wait(-1));
        };
        notifications.flush();
        try std.testing.expectEqual(0, notifications.pending.len);
        for (&targets, loops) |*target, loop| {
            try std.testing.expect(!target.queued);
            try std.testing.expect(try loop.wait(-1));
            try std.testing.expect(!try loop.wait(0));
        }
        notifications.flush();
        for (loops) |loop| try std.testing.expect(!try loop.wait(0));
    }
    try std.testing.expect(!failing.has_induced_failure);
}

const LoopbackUdpPair = struct {
    recv_sock: compat_socket.socket_t,
    send_sock: compat_socket.socket_t,

    fn init() !LoopbackUdpPair {
        const loopback = dns_resolve.initIp4(.{ 127, 0, 0, 1 }, 0);
        const recv_sock = try compat_socket.socketNonBlockingCloseOnExec(loopback.family(), compat_socket.SOCK.DGRAM, compat_socket.IPPROTO.UDP);
        errdefer compat_socket.close(recv_sock);
        try compat_socket.bind(recv_sock, loopback.sockaddrConst(), loopback.getOsSockLen());

        var local: compat_socket.sockaddr_storage = std.mem.zeroes(compat_socket.sockaddr_storage);
        var local_len: compat_socket.socklen_t = @sizeOf(compat_socket.sockaddr_storage);
        try compat_socket.getsockname(recv_sock, @ptrCast(&local), &local_len);

        const send_sock = try compat_socket.socketNonBlockingCloseOnExec(loopback.family(), compat_socket.SOCK.DGRAM, compat_socket.IPPROTO.UDP);
        errdefer compat_socket.close(send_sock);
        try compat_socket.connect(send_sock, @ptrCast(&local), local_len);
        return .{ .recv_sock = recv_sock, .send_sock = send_sock };
    }

    fn deinit(self: *LoopbackUdpPair) void {
        compat_socket.close(self.recv_sock);
        compat_socket.close(self.send_sock);
    }
};

const PacketNode = struct {
    next: ?*PacketNode = null,
    payload: [64]u8 = undefined,
};

const DrainCtx = struct {
    pool: *datagram_pool.SingleConsumerFreeListPool(PacketNode, "next"),
    captured: [64]u8 = undefined,
    len: usize = 0,
    from_pool: bool = false,
    calls: usize = 0,
};

const PlainDrainCtx = struct {
    captured: [64]u8 = undefined,
    len: usize = 0,
    calls: usize = 0,
};

fn handlePacketWithPool(ctx: *DrainCtx, packet: ?*PacketNode, peer_storage: compat_socket.sockaddr_storage, peer_len: compat_socket.socklen_t, nread: usize) void {
    _ = peer_storage;
    _ = peer_len;
    if (packet) |pkt| {
        ctx.calls += 1;
        @memcpy(ctx.captured[0..nread], pkt.payload[0..nread]);
        ctx.len = nread;
        ctx.from_pool = true;
        ctx.pool.release(pkt);
        return;
    }

    ctx.len = 0;
}

fn handlePacketPlain(ctx: *PlainDrainCtx, peer_storage: compat_socket.sockaddr_storage, peer_len: compat_socket.socklen_t, packet: []const u8) void {
    _ = peer_storage;
    _ = peer_len;
    ctx.calls += 1;
    @memcpy(ctx.captured[0..packet.len], packet);
    ctx.len = packet.len;
}

test "runtime.datagram_runtime: single-consumer pool acquires and releases reusable nodes" {
    var pool = try datagram_pool.SingleConsumerFreeListPool(PacketNode, "next").init(std.testing.allocator, 2);
    defer pool.deinit();

    try std.testing.expectEqual(@as(usize, 0), pool.allocatedCount());
    const first = pool.acquire() orelse return error.TestExpectedNode;
    try std.testing.expectEqual(@as(usize, 1), pool.allocatedCount());
    const second = pool.acquire() orelse return error.TestExpectedNode;
    try std.testing.expectEqual(@as(usize, 2), pool.allocatedCount());
    try std.testing.expect(pool.acquire() == null);

    pool.release(first);
    const reused = pool.acquire() orelse return error.TestExpectedNode;
    try std.testing.expect(reused == first);

    pool.releaseLocal(reused);
    pool.release(second);
    try std.testing.expectEqual(reused, pool.acquire().?);
    try std.testing.expectEqual(second, pool.acquire().?);
    try std.testing.expect(pool.acquire() == null);
}

test "runtime.datagram_runtime: single-consumer pool accepts concurrent releases" {
    const Pool = datagram_pool.SingleConsumerFreeListPool(PacketNode, "next");
    const Release = struct {
        fn run(pool: *Pool, node: *PacketNode) void {
            pool.release(node);
        }
    };

    var pool = try Pool.init(std.testing.allocator, 2);
    defer pool.deinit();
    const first = pool.acquire() orelse return error.TestExpectedNode;
    const second = pool.acquire() orelse return error.TestExpectedNode;

    const producer = try std.Thread.spawn(.{}, Release.run, .{ &pool, first });
    pool.release(second);
    producer.join();

    const reused_first = pool.acquire() orelse return error.TestExpectedNode;
    const reused_second = pool.acquire() orelse return error.TestExpectedNode;
    try std.testing.expect(reused_first != reused_second);
}

test "runtime.datagram_runtime: drainReadableSocketWithPool dispatches packet buffers from pool" {
    var wakeup = try LoopbackUdpPair.init();
    defer wakeup.deinit();

    var pool = try datagram_pool.SingleConsumerFreeListPool(PacketNode, "next").init(std.testing.allocator, 1);
    defer pool.deinit();

    var ctx = DrainCtx{ .pool = &pool };
    try std.testing.expectEqual(@as(usize, 5), try compat_net.send(wakeup.send_sock, "hello", 0));
    try compat_net.waitReadable(wakeup.recv_sock, WAIT_TIMEOUT_MS);

    var fallback: [64]u8 = undefined;
    _ = datagram_socket.drainReadableSocketWithPool(
        "payload",
        wakeup.recv_sock,
        &pool,
        fallback[0..],
        &ctx,
        handlePacketWithPool,
    );

    try std.testing.expect(ctx.from_pool);
    try std.testing.expectEqual(@as(usize, 5), ctx.len);
    try std.testing.expectEqualStrings("hello", ctx.captured[0..ctx.len]);
    try std.testing.expect(pool.acquire() != null);
}

test "runtime.datagram_runtime: packet exhaustion counts received drops but not empty receive attempts" {
    var pair = try LoopbackUdpPair.init();
    defer pair.deinit();
    var pool = try datagram_pool.SingleConsumerFreeListPool(PacketNode, "next").init(std.testing.allocator, 1);
    defer pool.deinit();
    var held = pool.acquire();
    try std.testing.expect(held != null);
    defer if (held) |node| pool.release(node);
    var ctx = DrainCtx{ .pool = &pool };
    var buffer: [64]u8 = undefined;
    try std.testing.expect(!datagram_socket.drainReadableSocketWithPool("payload", pair.recv_sock, &pool, &buffer, &ctx, handlePacketWithPool));
    try std.testing.expectEqual(0, pool.droppedCount());
    try std.testing.expectEqual(4, try compat_net.send(pair.send_sock, "drop", 0));
    try compat_net.waitReadable(pair.recv_sock, WAIT_TIMEOUT_MS);
    _ = datagram_socket.drainReadableSocketWithPool("payload", pair.recv_sock, &pool, &buffer, &ctx, handlePacketWithPool);
    try std.testing.expectEqual(1, pool.droppedCount());
    try std.testing.expectEqual(0, ctx.calls);
    pool.release(held.?);
    held = null;
    try std.testing.expectEqual(5, try compat_net.send(pair.send_sock, "alive", 0));
    try compat_net.waitReadable(pair.recv_sock, WAIT_TIMEOUT_MS);
    _ = datagram_socket.drainReadableSocketWithPool("payload", pair.recv_sock, &pool, &buffer, &ctx, handlePacketWithPool);
    try std.testing.expectEqual(1, pool.droppedCount());
    try std.testing.expectEqual(1, ctx.calls);
    try std.testing.expectEqualStrings("alive", ctx.captured[0..ctx.len]);
}

test "runtime.datagram_runtime: bound socket reports its actual address and lookup failures propagate" {
    const bind_addr = dns_resolve.initIp4(.{ 127, 0, 0, 1 }, 0);
    const sock = try compat_socket.socket(bind_addr.family(), compat_socket.SOCK.DGRAM, compat_socket.IPPROTO.UDP);
    defer compat_socket.close(sock);

    try datagram_socket.configureBoundDatagramSocket(sock, bind_addr, "test.datagram", "udp");

    const actual_addr = try dns_resolve.Address.fromSocket(sock);
    try std.testing.expect(actual_addr.getPort() != 0);
    try std.testing.expectEqual([4]u8{ 127, 0, 0, 1 }, (try actual_addr.getIpBytes()).ip4);
    try std.testing.expectError(error.GetSockNameFailed, dns_resolve.Address.fromSocket(compat_poll.INVALID_FD));
}

test "runtime.datagram_runtime: drainReadableSocket dispatches packets without pool" {
    var wakeup = try LoopbackUdpPair.init();
    defer wakeup.deinit();

    var ctx = PlainDrainCtx{};
    try std.testing.expectEqual(@as(usize, 5), try compat_net.send(wakeup.send_sock, "world", 0));
    try compat_net.waitReadable(wakeup.recv_sock, WAIT_TIMEOUT_MS);

    var recv_buf: [64]u8 = undefined;
    _ = datagram_socket.drainReadableSocket(wakeup.recv_sock, recv_buf[0..], &ctx, handlePacketPlain);

    try std.testing.expectEqual(@as(usize, 5), ctx.len);
    try std.testing.expectEqualStrings("world", ctx.captured[0..ctx.len]);
}

test "runtime.datagram_runtime: drainReadableSocket discards truncated datagrams" {
    var wakeup = try LoopbackUdpPair.init();
    defer wakeup.deinit();

    const oversized: [65]u8 = @splat('x');
    try std.testing.expectEqual(oversized.len, try compat_net.send(wakeup.send_sock, &oversized, 0));
    try std.testing.expectEqual(@as(usize, 2), try compat_net.send(wakeup.send_sock, "ok", 0));

    var ctx = PlainDrainCtx{};
    var recv_buf: [64]u8 = undefined;
    const deadline_ns = compat_net.makeDeadlineNs(@intCast(WAIT_TIMEOUT_MS));
    while (ctx.calls == 0) {
        _ = datagram_socket.drainReadableSocket(wakeup.recv_sock, recv_buf[0..], &ctx, handlePacketPlain);
        if (ctx.calls != 0) break;
        try compat_net.waitSocketUntil(wakeup.recv_sock, @intCast(compat_poll.POLL.IN), deadline_ns);
    }

    try std.testing.expectEqual(@as(usize, 1), ctx.calls);
    try std.testing.expectEqualStrings("ok", ctx.captured[0..ctx.len]);
}

test "runtime.datagram_runtime: pooled drain discards truncated datagrams" {
    var wakeup = try LoopbackUdpPair.init();
    defer wakeup.deinit();

    var pool = try datagram_pool.SingleConsumerFreeListPool(PacketNode, "next").init(std.testing.allocator, 1);
    defer pool.deinit();

    const oversized: [65]u8 = @splat('x');
    try std.testing.expectEqual(oversized.len, try compat_net.send(wakeup.send_sock, &oversized, 0));
    try std.testing.expectEqual(@as(usize, 2), try compat_net.send(wakeup.send_sock, "ok", 0));

    var ctx = DrainCtx{ .pool = &pool };
    var fallback: [64]u8 = undefined;
    const deadline_ns = compat_net.makeDeadlineNs(@intCast(WAIT_TIMEOUT_MS));
    while (ctx.calls == 0) {
        _ = datagram_socket.drainReadableSocketWithPool(
            "payload",
            wakeup.recv_sock,
            &pool,
            fallback[0..],
            &ctx,
            handlePacketWithPool,
        );
        if (ctx.calls != 0) break;
        try compat_net.waitSocketUntil(wakeup.recv_sock, @intCast(compat_poll.POLL.IN), deadline_ns);
    }

    try std.testing.expectEqual(@as(usize, 1), ctx.calls);
    try std.testing.expectEqualStrings("ok", ctx.captured[0..ctx.len]);
}

test "runtime.datagram_runtime: continuous receive yields with unread data and restores pooled buffers" {
    const Context = struct {
        sender: compat_socket.socket_t,
        pool: *datagram_pool.SingleConsumerFreeListPool(PacketNode, "next"),
        calls: usize = 0,
        fn replenish(self: *@This()) void {
            self.calls += 1;
            // Finite fallback makes an unbounded implementation fail rather than hang.
            if (self.calls < datagram_socket.RECEIVE_BUDGET * 2)
                _ = compat_net.send(self.sender, "x", 0) catch unreachable;
        }
        fn plain(self: *@This(), _: compat_socket.sockaddr_storage, _: compat_socket.socklen_t, _: []const u8) void {
            self.replenish();
        }
        fn pooled(self: *@This(), packet: ?*PacketNode, _: compat_socket.sockaddr_storage, _: compat_socket.socklen_t, _: usize) void {
            self.pool.release(packet.?);
            self.replenish();
        }
    };
    for ([_]bool{ false, true }) |pooled| {
        var pair = try LoopbackUdpPair.init();
        defer pair.deinit();
        var pool = try datagram_pool.SingleConsumerFreeListPool(PacketNode, "next").init(std.testing.allocator, 1);
        defer pool.deinit();
        var ctx = Context{ .sender = pair.send_sock, .pool = &pool };
        var buffer: [64]u8 = undefined;
        try compat_socket.setRecvBufferBytes(pair.recv_sock, 1024 * 1024);
        // Keep the receive queue ahead of the drain so budget exhaustion is observable
        // without depending on loopback delivery completing within a syscall.
        for (0..datagram_socket.RECEIVE_BUDGET * 2) |_|
            _ = try compat_net.send(pair.send_sock, "x", 0);
        try compat_net.waitReadable(pair.recv_sock, WAIT_TIMEOUT_MS);
        if (pooled) {
            try std.testing.expect(datagram_socket.drainReadableSocketWithPool("payload", pair.recv_sock, &pool, &buffer, &ctx, Context.pooled));
        } else {
            try std.testing.expect(datagram_socket.drainReadableSocket(pair.recv_sock, &buffer, &ctx, Context.plain));
        }
        try std.testing.expectEqual(datagram_socket.RECEIVE_BUDGET, ctx.calls);
        var fds = [_]compat_poll.pollfd{.{ .fd = pair.recv_sock, .events = @intCast(compat_poll.POLL.IN), .revents = 0 }};
        try std.testing.expectEqual(@as(usize, 1), try compat_poll.poll(&fds, 0));
        const returned = pool.acquire() orelse return error.PacketLeaked;
        pool.release(returned);
    }
}

test "runtime.datagram_runtime: discarded datagrams and exhausted pool still consume receive budget" {
    const Context = struct {
        calls: usize = 0,
        fn plain(self: *@This(), _: compat_socket.sockaddr_storage, _: compat_socket.socklen_t, _: []const u8) void {
            self.calls += 1;
        }
        fn pooled(self: *@This(), packet: ?*PacketNode, _: compat_socket.sockaddr_storage, _: compat_socket.socklen_t, _: usize) void {
            std.debug.assert(packet == null);
            self.calls += 1;
        }
    };
    const Mode = enum { empty, truncated, exhausted };
    for (std.enums.values(Mode)) |mode| {
        for ([_]bool{ false, true }) |pooled| {
            if (mode == .exhausted and !pooled) continue;
            var pair = try LoopbackUdpPair.init();
            defer pair.deinit();
            var pool = try datagram_pool.SingleConsumerFreeListPool(PacketNode, "next").init(std.testing.allocator, 1);
            defer pool.deinit();
            const held = if (mode == .exhausted) pool.acquire().? else null;
            defer if (held) |packet| pool.release(packet);
            var ctx = Context{};
            var buffer: [64]u8 = undefined;
            const oversized: [65]u8 = @splat('x');
            const payload: []const u8 = switch (mode) {
                .empty => "",
                .truncated => &oversized,
                .exhausted => "x",
            };
            try compat_socket.setRecvBufferBytes(pair.recv_sock, 1024 * 1024);
            const deadline_ns = compat_net.makeDeadlineNs(@intCast(WAIT_TIMEOUT_MS));
            while (true) {
                // Keep one budget plus an unread tail queued so the next bounded
                // turn exhausts its budget even when delivery is asynchronous.
                for (0..datagram_socket.RECEIVE_BUDGET + 1) |_|
                    _ = try compat_net.send(pair.send_sock, payload, 0);
                try compat_net.waitSocketUntil(pair.recv_sock, @intCast(compat_poll.POLL.IN), deadline_ns);
                ctx.calls = 0;
                const done = if (pooled)
                    datagram_socket.drainReadableSocketWithPool("payload", pair.recv_sock, &pool, &buffer, &ctx, Context.pooled)
                else
                    datagram_socket.drainReadableSocket(pair.recv_sock, &buffer, &ctx, Context.plain);
                if (done) break;
            }
            try std.testing.expectEqual(if (mode == .exhausted) datagram_socket.RECEIVE_BUDGET else @as(usize, 0), ctx.calls);
            var fds = [_]compat_poll.pollfd{.{ .fd = pair.recv_sock, .events = @intCast(compat_poll.POLL.IN), .revents = 0 }};
            try std.testing.expectEqual(@as(usize, 1), try compat_poll.poll(&fds, 0));
        }
    }
}
