// Application listener plans resolve defaults and transport topology without coupling W and Q.
const std = @import("std");
const wizdns = @import("wizdns");
const plans = wizdns.internals.app.listener_plan;
const Listener = wizdns.config.types.Listener;

test "app listener plan: allocation failure and invalid listeners roll back before startup" {
    const allocator = std.testing.allocator;
    const valid = Listener{ .name = "first", .protocol = "udp", .address = "127.0.0.1", .port = 0 };
    var failing = std.testing.FailingAllocator.init(allocator, .{ .fail_index = 0 });
    try std.testing.expectError(error.OutOfMemory, plans.create(failing.allocator(), &.{valid}));
    try std.testing.expect(failing.has_induced_failure);

    var invalid = Listener{ .name = "second", .protocol = "smtp", .address = "127.0.0.1", .port = 0 };
    try std.testing.expectError(error.UnsupportedListenerProtocol, plans.create(allocator, &.{ valid, invalid }));
    invalid.protocol = "dot";
    try std.testing.expectError(error.TLSConfigRequired, plans.create(allocator, &.{ valid, invalid }));
    invalid.protocol = "doh";
    invalid.tls = .{ .alpn_protocols = &.{"unsupported"} };
    try std.testing.expectError(error.UnsupportedListenerProtocol, plans.create(allocator, &.{ valid, invalid }));
}

test "app listener plan: W and Q remain independent across enabled HTTP versions" {
    const Case = struct { alpn: ?[]const []const u8, h1: bool, h2: bool, h3: bool };
    const cases = [_]Case{
        .{ .alpn = null, .h1 = true, .h2 = true, .h3 = false },
        .{ .alpn = &.{"h2"}, .h1 = false, .h2 = true, .h3 = false },
        .{ .alpn = &.{"http/1.1"}, .h1 = true, .h2 = false, .h3 = false },
        .{ .alpn = &.{"h3"}, .h1 = false, .h2 = false, .h3 = true },
        .{ .alpn = &.{ "h3", "h2", "http/1.1" }, .h1 = true, .h2 = true, .h3 = true },
    };
    for (cases) |case| {
        for ([_]usize{ 1, 2, 8, 256 }) |workers| {
            for ([_]usize{ 1, 3, 512, 262144 }) |capacity| {
                const listeners = [_]Listener{.{ .name = "matrix", .protocol = "doh", .address = "127.0.0.1", .port = 0, .worker_count = workers, .query_concurrency = capacity, .tls = .{ .alpn_protocols = case.alpn } }};
                const planned = try plans.create(std.testing.allocator, &listeners);
                defer std.testing.allocator.free(planned);
                try std.testing.expectEqual(workers, planned[0].runtime.workers);
                try std.testing.expectEqual(capacity, planned[0].runtime.capacity);
                if (case.h3) {
                    try std.testing.expect(planned[0].h3_runtime != null);
                    try std.testing.expectEqual(workers, planned[0].h3_runtime.?.workers);
                    try std.testing.expectEqual(capacity, planned[0].h3_runtime.?.capacity);
                } else {
                    try std.testing.expect(planned[0].h3_runtime == null);
                }
                try std.testing.expectEqual(case.h1, planned[0].http.http1);
                try std.testing.expectEqual(case.h2, planned[0].http.http2);
                try std.testing.expectEqual(case.h3, planned[0].http.http3);
            }
        }
    }
}

test "app listener plan: omitted limits use per-protocol defaults including mixed DoH" {
    const listeners = [_]Listener{
        .{ .name = "udp", .protocol = "udp", .address = "127.0.0.1", .port = 0 },
        .{ .name = "udp-workers", .protocol = "udp", .address = "127.0.0.1", .port = 0, .worker_count = 2 },
        .{ .name = "tcp", .protocol = "tcp", .address = "127.0.0.1", .port = 0 },
        .{ .name = "dot", .protocol = "dot", .address = "127.0.0.1", .port = 0, .tls = .{} },
        .{ .name = "doq", .protocol = "doq", .address = "127.0.0.1", .port = 0, .tls = .{} },
        .{ .name = "doh-default", .protocol = "doh", .address = "127.0.0.1", .port = 0, .tls = .{} },
        .{ .name = "doh-h1", .protocol = "doh", .address = "127.0.0.1", .port = 0, .tls = .{ .alpn_protocols = &.{"http/1.1"} } },
        .{ .name = "doh-h2", .protocol = "doh", .address = "127.0.0.1", .port = 0, .tls = .{ .alpn_protocols = &.{"h2"} } },
        .{ .name = "doh-h3", .protocol = "doh", .address = "127.0.0.1", .port = 0, .tls = .{ .alpn_protocols = &.{"h3"} } },
        .{ .name = "doh-mixed", .protocol = "doh", .address = "127.0.0.1", .port = 0, .tls = .{ .alpn_protocols = &.{ "h3", "h2", "http/1.1" } } },
    };
    const planned = try plans.create(std.testing.allocator, &listeners);
    defer std.testing.allocator.free(planned);

    try std.testing.expectEqual(@as(usize, 1), planned[0].runtime.workers);
    try std.testing.expectEqual(@as(usize, 2), planned[1].runtime.workers);
    try std.testing.expectEqual(@as(usize, 2), planned[2].runtime.workers);
    try std.testing.expectEqual(@as(usize, 2), planned[3].runtime.workers);
    try std.testing.expectEqual(@as(usize, 2), planned[4].runtime.workers);
    try std.testing.expectEqual(@as(usize, 4), planned[5].runtime.workers);
    try std.testing.expect(planned[5].h3_runtime == null);
    try std.testing.expectEqual(@as(usize, 4), planned[6].runtime.workers);
    try std.testing.expect(planned[6].h3_runtime == null);
    try std.testing.expectEqual(@as(usize, 4), planned[7].runtime.workers);
    try std.testing.expect(planned[7].h3_runtime == null);
    try std.testing.expectEqual(@as(usize, 2), planned[8].runtime.workers);
    try std.testing.expectEqual(@as(usize, 2), planned[8].h3_runtime.?.workers);
    try std.testing.expectEqual(@as(usize, 4), planned[9].runtime.workers);
    try std.testing.expectEqual(@as(usize, 2), planned[9].h3_runtime.?.workers);
    try std.testing.expectEqual(@as(usize, 512), planned[9].h3_runtime.?.capacity);
    try std.testing.expectEqual(@as(usize, 512), planned[0].runtime.capacity);
    try std.testing.expectEqual(@as(u16, 0), planned[0].address.getPort());
}
