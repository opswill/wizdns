// Ingress manager basic tests.

const std = @import("std");
const wizdns = @import("wizdns");

const manager_mod = wizdns.ingress.manager;
const upstreams = wizdns.upstream;
const query_mod = wizdns.query;
const config = wizdns.config;
const stop_source = wizdns.internals.runtime.stop_source;
const compat_signal = wizdns.platform.compat.signal;
const tmpdir = @import("../../support/core/tmpdir.zig");

const cert_pem = @embedFile("../../fixtures/tls/server.crt");
const key_pem = @embedFile("../../fixtures/tls/server.key");

fn initManager(allocator: std.mem.Allocator, listeners: []const config.types.Listener, dispatcher: *query_mod.Dispatcher, stop: *stop_source.Source) !manager_mod.Manager {
    const plans = try wizdns.internals.app.listener_plan.create(allocator, listeners);
    defer allocator.free(plans);
    return manager_mod.Manager.init(allocator, plans, dispatcher, stop);
}

fn makeDummyDispatcher(allocator: std.mem.Allocator) !query_mod.Dispatcher {
    const server = try allocator.create(upstreams.Server);
    errdefer allocator.destroy(server);
    server.* = .{
        .name = "dummy",
        .allocator = allocator,
        .resolver = .{
            .workers = 1,
            .name = "dummy",
            .allocator = allocator,
            .query_limit = wizdns.runtime.limits.DEFAULT_UPSTREAM_QUERY_CONCURRENCY,
            .protocol_type = .udp,
        },
    };

    return .{
        .upstream = .{ .server = server },
        .refresh_queue = try query_mod.RefreshQueue.init(std.testing.io, allocator, 8, 1),
        .allocator = allocator,
    };
}

fn deinitDummyDispatcher(dispatcher: *query_mod.Dispatcher, allocator: std.mem.Allocator) void {
    dispatcher.refresh_queue.deinit();
    dispatcher.upstream.server.deinit();
    allocator.destroy(dispatcher.upstream.server);
}

fn writeListenerTlsFiles(tmp: *tmpdir.Tmp) !struct { cert_path: []u8, key_path: []u8 } {
    try tmpdir.writeFile(tmp.dir(), "server.crt", cert_pem);
    try tmpdir.writeFile(tmp.dir(), "server.key", key_pem);
    const cert_path = try tmp.pathAlloc(std.testing.allocator, "server.crt");
    errdefer std.testing.allocator.free(cert_path);
    return .{
        .cert_path = cert_path,
        .key_path = try tmp.pathAlloc(std.testing.allocator, "server.key"),
    };
}

test "ingress.manager: unsupported protocol fails during runtime init" {
    try compat_signal.init();
    defer compat_signal.deinit();
    var stop: stop_source.Source = .{};
    defer stop.deinit();
    const allocator = std.testing.allocator;
    var dispatcher = try makeDummyDispatcher(allocator);
    defer deinitDummyDispatcher(&dispatcher, allocator);

    const listeners = [_]config.types.Listener{.{
        .name = "bad",
        .protocol = "smtp",
        .address = "127.0.0.1",
        .port = 5300,
    }};

    try std.testing.expectError(error.UnsupportedListenerProtocol, initManager(allocator, listeners[0..], &dispatcher, &stop));
    // Pre-validation rejects invalid specifications before spawning any threads or tripping stop.
    try std.testing.expect(!stop.isStopped());
}

test "ingress.manager: thread table allocation failure leaves borrowed stop source active" {
    try compat_signal.init();
    defer compat_signal.deinit();
    var stop: stop_source.Source = .{};
    defer stop.deinit();
    var dispatcher = try makeDummyDispatcher(std.testing.allocator);
    defer deinitDummyDispatcher(&dispatcher, std.testing.allocator);
    const listeners = [_]config.types.Listener{.{
        .name = "allocation-failure",
        .protocol = "udp",
        .address = "127.0.0.1",
        .port = 0,
    }};
    var failing = std.testing.FailingAllocator.init(std.testing.allocator, .{ .fail_index = 0 });
    try std.testing.expectError(error.OutOfMemory, initManager(failing.allocator(), &listeners, &dispatcher, &stop));
    try std.testing.expect(failing.has_induced_failure);
    try std.testing.expectEqual(failing.allocated_bytes, failing.freed_bytes);
    try std.testing.expect(!stop.isStopped());
}

test "ingress.manager: startup sync allocation failure releases the thread table" {
    try compat_signal.init();
    defer compat_signal.deinit();
    var stop: stop_source.Source = .{};
    defer stop.deinit();
    var dispatcher = try makeDummyDispatcher(std.testing.allocator);
    defer deinitDummyDispatcher(&dispatcher, std.testing.allocator);
    const listeners = [_]config.types.Listener{.{
        .name = "startup-allocation-failure",
        .protocol = "udp",
        .address = "127.0.0.1",
        .port = 0,
    }};
    var failing = std.testing.FailingAllocator.init(std.testing.allocator, .{ .fail_index = 1 });
    try std.testing.expectError(error.OutOfMemory, initManager(failing.allocator(), &listeners, &dispatcher, &stop));
    try std.testing.expect(failing.has_induced_failure);
    try std.testing.expectEqual(failing.allocated_bytes, failing.freed_bytes);
    try std.testing.expect(!stop.isStopped());
}

test "ingress.manager: injected stop source does not require a private signal relay" {
    var stop: stop_source.Source = .{};
    defer stop.deinit();
    var dispatcher = try makeDummyDispatcher(std.testing.allocator);
    defer deinitDummyDispatcher(&dispatcher, std.testing.allocator);
    var manager = try initManager(std.testing.allocator, &.{}, &dispatcher, &stop);
    manager.deinit(std.testing.allocator);
    try std.testing.expect(stop.isStopped());
}

test "ingress.manager: tls listener without tls config fails during runtime init" {
    try compat_signal.init();
    defer compat_signal.deinit();
    var stop: stop_source.Source = .{};
    defer stop.deinit();
    const allocator = std.testing.allocator;
    var dispatcher = try makeDummyDispatcher(allocator);
    defer deinitDummyDispatcher(&dispatcher, allocator);

    const listeners = [_]config.types.Listener{.{
        .name = "dot-no-tls",
        .protocol = "dot",
        .address = "127.0.0.1",
        .port = 8530,
        .tls = null,
    }};

    try std.testing.expectError(error.TLSConfigRequired, initManager(allocator, listeners[0..], &dispatcher, &stop));
}

test "ingress.manager: udp listener can start on ephemeral port and deinit requests stop" {
    const allocator = std.testing.allocator;
    try compat_signal.init();
    defer compat_signal.deinit();
    var stop: stop_source.Source = .{};
    defer stop.deinit();

    var dispatcher = try makeDummyDispatcher(allocator);
    defer deinitDummyDispatcher(&dispatcher, allocator);

    const listeners = [_]config.types.Listener{.{
        .name = "udp-ok",
        .protocol = "udp",
        .address = "127.0.0.1",
        .port = 0,
    }};

    {
        var manager = try initManager(allocator, listeners[0..], &dispatcher, &stop);
        defer manager.deinit(allocator);
        try std.testing.expectEqual(@as(usize, 1), manager.threads.items.len);
        try std.testing.expect(!compat_signal.shouldStop());
    }
    try std.testing.expect(compat_signal.shouldStop());
    try std.testing.expect(stop.isStopped());
}

test "ingress.manager: tcp listener can start on ephemeral port and deinit requests stop" {
    const allocator = std.testing.allocator;
    try compat_signal.init();
    defer compat_signal.deinit();
    var stop: stop_source.Source = .{};
    defer stop.deinit();

    var dispatcher = try makeDummyDispatcher(allocator);
    defer deinitDummyDispatcher(&dispatcher, allocator);

    const listeners = [_]config.types.Listener{.{
        .name = "tcp-ok",
        .protocol = "tcp",
        .address = "127.0.0.1",
        .port = 0,
    }};

    {
        var manager = try initManager(allocator, listeners[0..], &dispatcher, &stop);
        defer manager.deinit(allocator);
        try std.testing.expectEqual(@as(usize, 1), manager.threads.items.len);
        try std.testing.expect(!compat_signal.shouldStop());
    }
    try std.testing.expect(compat_signal.shouldStop());
    try std.testing.expect(stop.isStopped());
}

test "ingress.manager: dot listener with tls config can start on ephemeral port and deinit requests stop" {
    const allocator = std.testing.allocator;
    try compat_signal.init();
    defer compat_signal.deinit();
    var stop: stop_source.Source = .{};
    defer stop.deinit();

    var tmp = tmpdir.Tmp.init();
    defer tmp.deinit();

    const tls_files = try writeListenerTlsFiles(&tmp);
    defer allocator.free(tls_files.cert_path);
    defer allocator.free(tls_files.key_path);

    var dispatcher = try makeDummyDispatcher(allocator);
    defer deinitDummyDispatcher(&dispatcher, allocator);

    const listeners = [_]config.types.Listener{.{
        .name = "dot-ok",
        .protocol = "dot",
        .address = "127.0.0.1",
        .port = 0,
        .tls = .{
            .cert_file = tls_files.cert_path,
            .key_file = tls_files.key_path,
            .min_version = "1.2",
        },
    }};

    {
        var manager = try initManager(allocator, listeners[0..], &dispatcher, &stop);
        defer manager.deinit(allocator);
        try std.testing.expectEqual(@as(usize, 1), manager.threads.items.len);
        try std.testing.expect(!compat_signal.shouldStop());
    }
    try std.testing.expect(compat_signal.shouldStop());
    try std.testing.expect(stop.isStopped());
}

test "ingress.manager: doh listener with h3 alpn can start on ephemeral port and deinit requests stop" {
    const allocator = std.testing.allocator;
    try compat_signal.init();
    defer compat_signal.deinit();
    var stop: stop_source.Source = .{};
    defer stop.deinit();

    var tmp = tmpdir.Tmp.init();
    defer tmp.deinit();

    const tls_files = try writeListenerTlsFiles(&tmp);
    defer allocator.free(tls_files.cert_path);
    defer allocator.free(tls_files.key_path);

    var dispatcher = try makeDummyDispatcher(allocator);
    defer deinitDummyDispatcher(&dispatcher, allocator);

    const listeners = [_]config.types.Listener{.{
        .name = "doh3-ok",
        .protocol = "doh",
        .address = "127.0.0.1",
        .port = 0,
        .tls = .{
            .cert_file = tls_files.cert_path,
            .key_file = tls_files.key_path,
            .min_version = "1.3",
            .alpn_protocols = &[_][]const u8{"h3"},
        },
    }};

    {
        var manager = try initManager(allocator, listeners[0..], &dispatcher, &stop);
        defer manager.deinit(allocator);
        try std.testing.expectEqual(@as(usize, 1), manager.threads.items.len);
        try std.testing.expect(!compat_signal.shouldStop());
    }
    try std.testing.expect(compat_signal.shouldStop());
    try std.testing.expect(stop.isStopped());
}

test "ingress.manager: doh listener with stream and h3 alpn starts both runtimes" {
    const allocator = std.testing.allocator;
    try compat_signal.init();
    defer compat_signal.deinit();
    var stop: stop_source.Source = .{};
    defer stop.deinit();

    var tmp = tmpdir.Tmp.init();
    defer tmp.deinit();

    const tls_files = try writeListenerTlsFiles(&tmp);
    defer allocator.free(tls_files.cert_path);
    defer allocator.free(tls_files.key_path);

    var dispatcher = try makeDummyDispatcher(allocator);
    defer deinitDummyDispatcher(&dispatcher, allocator);

    const listeners = [_]config.types.Listener{.{
        .name = "doh-all",
        .protocol = "doh",
        .address = "127.0.0.1",
        .port = 0,
        .tls = .{
            .cert_file = tls_files.cert_path,
            .key_file = tls_files.key_path,
            .min_version = "1.2",
            .alpn_protocols = &[_][]const u8{ "h2", "h3" },
        },
    }};

    {
        var manager = try initManager(allocator, listeners[0..], &dispatcher, &stop);
        defer manager.deinit(allocator);
        try std.testing.expectEqual(@as(usize, 2), manager.threads.items.len);
        try std.testing.expect(!compat_signal.shouldStop());
    }
    try std.testing.expect(compat_signal.shouldStop());
    try std.testing.expect(stop.isStopped());
}

test "ingress.manager: doq listener with tls config can start on ephemeral port and deinit requests stop" {
    const allocator = std.testing.allocator;
    try compat_signal.init();
    defer compat_signal.deinit();
    var stop: stop_source.Source = .{};
    defer stop.deinit();

    var tmp = tmpdir.Tmp.init();
    defer tmp.deinit();

    const tls_files = try writeListenerTlsFiles(&tmp);
    defer allocator.free(tls_files.cert_path);
    defer allocator.free(tls_files.key_path);

    var dispatcher = try makeDummyDispatcher(allocator);
    defer deinitDummyDispatcher(&dispatcher, allocator);

    const listeners = [_]config.types.Listener{.{
        .name = "doq-ok",
        .protocol = "doq",
        .address = "127.0.0.1",
        .port = 0,
        .tls = .{
            .cert_file = tls_files.cert_path,
            .key_file = tls_files.key_path,
            .min_version = "1.3",
        },
    }};

    {
        var manager = try initManager(allocator, listeners[0..], &dispatcher, &stop);
        defer manager.deinit(allocator);
        try std.testing.expectEqual(@as(usize, 1), manager.threads.items.len);
        try std.testing.expect(!compat_signal.shouldStop());
    }
    try std.testing.expect(compat_signal.shouldStop());
    try std.testing.expect(stop.isStopped());
}

test "ingress.manager: partial startup broadcasts borrowed stop before joining listeners" {
    try compat_signal.init();
    defer compat_signal.deinit();
    var stop: stop_source.Source = .{};
    defer stop.deinit();
    var dispatcher = try makeDummyDispatcher(std.testing.allocator);
    defer deinitDummyDispatcher(&dispatcher, std.testing.allocator);
    const listeners = [_]config.types.Listener{
        .{ .name = "started", .protocol = "udp", .address = "127.0.0.1", .port = 0 },
        .{
            .name = "missing-tls-files",
            .protocol = "dot",
            .address = "127.0.0.1",
            .port = 0,
            .tls = .{
                .cert_file = "/nonexistent/wizdns-missing.crt",
                .key_file = "/nonexistent/wizdns-missing.key",
            },
        },
    };
    try std.testing.expectError(error.ListenerStartupFailed, initManager(std.testing.allocator, &listeners, &dispatcher, &stop));
    try std.testing.expect(stop.isStopped());
    try std.testing.expect(stop.head == null);
}

test "ingress.manager: shared stop remains owned by caller after listener retirement" {
    try compat_signal.init();
    defer compat_signal.deinit();
    var stop: stop_source.Source = .{};
    defer stop.deinit();
    var dispatcher = try makeDummyDispatcher(std.testing.allocator);
    defer deinitDummyDispatcher(&dispatcher, std.testing.allocator);
    const listeners = [_]config.types.Listener{
        .{ .name = "udp", .protocol = "udp", .address = "127.0.0.1", .port = 0 },
        .{ .name = "tcp", .protocol = "tcp", .address = "127.0.0.1", .port = 0 },
    };
    var manager = try initManager(std.testing.allocator, &listeners, &dispatcher, &stop);
    stop.stop();
    manager.deinit(std.testing.allocator);
    try std.testing.expect(stop.isStopped());
    try std.testing.expect(stop.head == null);
}

const StorageAccounting = struct {
    inner: std.testing.FailingAllocator,
    mutex: std.Io.Mutex = .init,

    fn allocator(self: *@This()) std.mem.Allocator {
        return .{ .ptr = self, .vtable = &.{ .alloc = alloc, .resize = resize, .remap = remap, .free = free } };
    }

    fn live(self: *@This()) usize {
        self.mutex.lockUncancelable(std.testing.io);
        defer self.mutex.unlock(std.testing.io);
        return self.inner.allocated_bytes - self.inner.freed_bytes;
    }

    fn alloc(raw: *anyopaque, len: usize, alignment: std.mem.Alignment, address: usize) ?[*]u8 {
        const self: *@This() = @ptrCast(@alignCast(raw));
        self.mutex.lockUncancelable(std.testing.io);
        defer self.mutex.unlock(std.testing.io);
        return self.inner.allocator().rawAlloc(len, alignment, address);
    }

    fn resize(raw: *anyopaque, memory: []u8, alignment: std.mem.Alignment, len: usize, address: usize) bool {
        const self: *@This() = @ptrCast(@alignCast(raw));
        self.mutex.lockUncancelable(std.testing.io);
        defer self.mutex.unlock(std.testing.io);
        return self.inner.allocator().rawResize(memory, alignment, len, address);
    }

    fn remap(raw: *anyopaque, memory: []u8, alignment: std.mem.Alignment, len: usize, address: usize) ?[*]u8 {
        const self: *@This() = @ptrCast(@alignCast(raw));
        self.mutex.lockUncancelable(std.testing.io);
        defer self.mutex.unlock(std.testing.io);
        return self.inner.allocator().rawRemap(memory, alignment, len, address);
    }

    fn free(raw: *anyopaque, memory: []u8, alignment: std.mem.Alignment, address: usize) void {
        const self: *@This() = @ptrCast(@alignCast(raw));
        self.mutex.lockUncancelable(std.testing.io);
        defer self.mutex.unlock(std.testing.io);
        self.inner.allocator().rawFree(memory, alignment, address);
    }
};

fn storageAtReady(listener: config.types.Listener, dispatcher: *query_mod.Dispatcher) !usize {
    try compat_signal.init();
    defer compat_signal.deinit();
    var stop: stop_source.Source = .{};
    defer stop.deinit();
    var accounting: StorageAccounting = .{ .inner = .init(std.testing.allocator, .{}) };
    const allocator = accounting.allocator();
    var manager = try initManager(allocator, &.{listener}, dispatcher, &stop);
    const bytes = accounting.live();
    manager.deinit(allocator);
    try std.testing.expectEqual(0, accounting.live());
    return bytes;
}

test "ingress.manager: listener storage growth stays shared across worker counts" {
    var tmp = tmpdir.Tmp.init();
    defer tmp.deinit();
    const tls_files = try writeListenerTlsFiles(&tmp);
    defer std.testing.allocator.free(tls_files.cert_path);
    defer std.testing.allocator.free(tls_files.key_path);
    var dispatcher = try makeDummyDispatcher(std.testing.allocator);
    defer deinitDummyDispatcher(&dispatcher, std.testing.allocator);
    const Case = struct { name: []const u8, protocol: []const u8, alpn: ?[]const []const u8 = null, packet_bytes: usize = 0 };
    const cases = [_]Case{
        .{ .name = "udp", .protocol = "udp", .packet_bytes = @sizeOf(wizdns.internals.ingress.udp_query_owner.Packet) },
        .{ .name = "tcp", .protocol = "tcp" },
        .{ .name = "dot", .protocol = "dot" },
        .{ .name = "h1", .protocol = "doh", .alpn = &.{"http/1.1"} },
        .{ .name = "h2", .protocol = "doh", .alpn = &.{"h2"} },
        .{ .name = "h3", .protocol = "doh", .alpn = &.{"h3"}, .packet_bytes = @sizeOf(wizdns.internals.ingress.quic.connection_owner.Packet) },
        .{ .name = "doq", .protocol = "doq", .packet_bytes = @sizeOf(wizdns.internals.ingress.quic.connection_owner.Packet) },
        .{ .name = "mixed", .protocol = "doh", .alpn = &.{ "http/1.1", "h2", "h3" }, .packet_bytes = @sizeOf(wizdns.internals.ingress.quic.connection_owner.Packet) },
    };
    for (cases) |case| {
        var bytes: [2][2]usize = undefined;
        for ([_]usize{ 1, 8 }, 0..) |workers, wi| for ([_]usize{ 128, 512 }, 0..) |capacity, qi| {
            bytes[wi][qi] = try storageAtReady(.{
                .name = case.name,
                .protocol = case.protocol,
                .address = "127.0.0.1",
                .port = 0,
                .worker_count = workers,
                .query_concurrency = capacity,
                .tls = if (std.mem.eql(u8, case.protocol, "udp") or std.mem.eql(u8, case.protocol, "tcp")) null else .{
                    .cert_file = tls_files.cert_path,
                    .key_file = tls_files.key_path,
                    .alpn_protocols = case.alpn,
                },
            }, &dispatcher);
        };
        try std.testing.expect(bytes[0][1] > bytes[0][0]);
        try std.testing.expect(bytes[1][1] > bytes[1][0]);
        const single_growth = bytes[0][1] - bytes[0][0];
        const shared_growth = bytes[1][1] - bytes[1][0];
        const difference = if (single_growth > shared_growth) single_growth - shared_growth else shared_growth - single_growth;
        // Ready can race the first empty receive's bounded packet preparation; stream storage has no allowance.
        const receive_owners: usize = if (std.mem.eql(u8, case.protocol, "udp") and wizdns.platform.compat.socket.supportsUdpReusePortLoadBalance()) 8 else 1;
        const receive_bytes = case.packet_bytes * wizdns.platform.compat.net.max_mmsg_batch;
        try std.testing.expect(difference <= (receive_owners + 1) * receive_bytes);
    }
}
