// Verify metrics snapshots remain owned and usable during updates and allocation failures.
const std = @import("std");
const wizdns = @import("wizdns");
const metrics = wizdns.observability.metrics;
const listeners = [_]wizdns.config.types.Listener{.{
    .name = "udp-main",
    .protocol = "udp",
    .address = "127.0.0.1",
    .port = 53,
}};

fn snapshotWithAllocationFailures(allocator: std.mem.Allocator, collector: *metrics.MetricsCollector) !void {
    var snapshot = try collector.snapshot(allocator);
    defer snapshot.deinit(allocator);
    try std.testing.expectEqualStrings("example.com", snapshot.top_domains[0].domain);
    collector.observeDomain("second.example");
    try std.testing.expectEqualStrings("example.com", snapshot.top_domains[0].domain);
}

test "metrics snapshot: allocation rollback preserves collector and owned domains" {
    const collector = try metrics.MetricsCollector.init(std.testing.io, std.testing.allocator, &listeners, &.{}, &.{});
    defer collector.deinit();
    for (0..100) |_| collector.observeDomain("example.com");
    collector.observeDomain("second.example");
    try std.testing.checkAllAllocationFailures(std.testing.allocator, snapshotWithAllocationFailures, .{collector});
    var snapshot = try collector.snapshot(std.testing.allocator);
    defer snapshot.deinit(std.testing.allocator);
    try std.testing.expectEqualStrings("example.com", snapshot.top_domains[0].domain);
}

test "metrics snapshot: concurrent counters and runtime attachment remain readable" {
    const collector = try metrics.MetricsCollector.init(std.testing.io, std.testing.allocator, &listeners, &.{}, &.{});
    defer collector.deinit();
    const Worker = struct {
        fn runtime(_: *anyopaque) metrics.ListenerRuntimeSnapshot {
            return .{ .active_units = 7 };
        }
        fn run(c: *metrics.MetricsCollector) void {
            var context: u8 = 0;
            for (0..10000) |_| {
                c.attachListenerRuntime("udp-main", &context, runtime);
                c.noteRequest("udp-main", null, 1);
                c.noteFinalResponse("udp-main", 0);
                c.observeRequestDuration("udp-main", 1000);
                c.detachListenerRuntime("udp-main", &context);
            }
        }
    };
    {
        const worker = try std.Thread.spawn(.{}, Worker.run, .{collector});
        defer worker.join();
        var previous: u64 = 0;
        for (0..50) |_| {
            var snapshot = try collector.snapshot(std.testing.allocator);
            defer snapshot.deinit(std.testing.allocator);
            const listener = snapshot.listeners[0];
            try std.testing.expect(listener.requests >= previous and listener.requests <= 10000);
            previous = listener.requests;
            if (listener.runtime) |runtime| try std.testing.expectEqual(@as(usize, 7), runtime.active_units);
        }
    }
    var snapshot = try collector.snapshot(std.testing.allocator);
    defer snapshot.deinit(std.testing.allocator);
    try std.testing.expectEqual(@as(u64, 10000), snapshot.listeners[0].requests);
    try std.testing.expectEqual(@as(u64, 10000), snapshot.listeners[0].responses);
    try std.testing.expectEqual(@as(u64, 10000), snapshot.listeners[0].request_duration.count);
    try std.testing.expect(snapshot.listeners[0].runtime == null);
}
