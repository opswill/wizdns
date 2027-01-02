// Terminal delivery releases operation storage and business admission before a callback can submit again.
const std = @import("std");
const wizdns = @import("wizdns");
const Fake = @import("../../support/upstream_fixtures.zig").FakeAsyncDriver;
const buildQuery = @import("../../../support/dns/dns_helpers.zig").buildDnsQuery;
const Completion = wizdns.upstream.async_operation.UpstreamCompletion;

const Capture = struct {
    resolver: *wizdns.upstream.ProtocolResolver,
    driver: *Fake,
    packet: []const u8,
    done: std.Io.Event = .unset,
    failure: ?anyerror = null,
    business_inflight: u64 = 1,
    lane_inflight: usize = 1,
    completed: usize = 0,

    fn complete(context: *anyopaque, generation: u64, completion: Completion) void {
        const self: *@This() = @ptrCast(@alignCast(context));
        var owned = completion;
        defer owned.deinit();
        self.completed += 1;
        if (generation == 2) {
            if (owned != .ok) self.failure = error.SecondQueryFailed;
            self.done.set(std.testing.io);
            return;
        }
        self.business_inflight = self.resolver.resolver_inflight_count.load(.acquire);
        self.lane_inflight = self.resolver.runtime_lanes[0].inflight();
        self.driver.mode = .ok;
        self.driver.delay_ns = 0;
        _ = self.resolver.submitRuntimeAsync(.{
            .name = "completion.admission.test",
            .qtype = 1,
            .query_packet = self.packet,
            .request_id = "REENTER2".*,
            .generation = 2,
            .completion_ctx = self,
            .completion_fn = complete,
        }) catch |err| {
            self.failure = err;
            self.done.set(std.testing.io);
        };
    }
};

test "resolver completion: U=1 callbacks can immediately submit after success failure or cancel" {
    for ([_]enum { success, failure, cancel }{ .success, .failure, .cancel }) |kind| {
        var driver: Fake = .{ .mode = if (kind == .failure) .fail else .ok, .delay_ns = if (kind == .cancel) 60 * std.time.ns_per_s else 0 };
        var drivers = [_]wizdns.internals.outbound.dns_client.async_driver.AsyncDriver{driver.asDriver()};
        var resolver: wizdns.upstream.ProtocolResolver = .{
            .workers = 1,
            .name = "completion-admission",
            .allocator = std.testing.allocator,
            .protocol_type = .udp,
            .query_limit = 1,
            .async_drivers = &drivers,
        };
        defer resolver.deinit();
        try resolver.ensureRuntime();
        const packet = try buildQuery(std.testing.allocator, 1, "completion.admission.test", 1);
        defer std.testing.allocator.free(packet);
        var capture: Capture = .{ .resolver = &resolver, .driver = &driver, .packet = packet };
        var operation = try resolver.submitRuntimeAsync(.{
            .name = "completion.admission.test",
            .qtype = 1,
            .query_packet = packet,
            .request_id = "REENTER1".*,
            .generation = 1,
            .completion_ctx = &capture,
            .completion_fn = Capture.complete,
        });
        if (kind == .cancel) operation.cancel();
        try capture.done.waitTimeout(std.testing.io, .{ .duration = .{ .raw = .fromSeconds(5), .clock = .awake } });
        try std.testing.expectEqual(0, capture.business_inflight);
        try std.testing.expectEqual(0, capture.lane_inflight);
        if (capture.failure) |err| return err;
        try std.testing.expectEqual(2, capture.completed);
    }
}
