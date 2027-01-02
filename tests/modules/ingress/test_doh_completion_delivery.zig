// DoH delivers local results inline and resumes upstream completions on the request owner.
const std = @import("std");
const wizdns = @import("wizdns");
const fixtures = @import("../support/upstream_fixtures.zig");
const execute = wizdns.internals.ingress.doh.request_execute;
const async_types = wizdns.runtime.async_query_types;
const UpstreamCompletion = wizdns.upstream.async_operation.UpstreamCompletion;

const Delivery = struct {
    ready: std.Io.Event = .unset,
    op: *execute.PendingOp = undefined,
    generation: u64 = undefined,
    completion: UpstreamCompletion = undefined,

    fn publish(ctx: *anyopaque, op: *execute.PendingOp, generation: u64, completion: UpstreamCompletion) void {
        const self: *Delivery = @ptrCast(@alignCast(ctx));
        std.debug.assert(!self.ready.isSet());
        self.op = op;
        self.generation = generation;
        self.completion = completion;
        self.ready.set(std.testing.io);
    }
};

const Capture = struct {
    expected_input: []const u8,
    result: ?async_types.AsyncQueryResult = null,

    fn accept(ctx: *anyopaque, result: async_types.AsyncQueryResult) void {
        const self: *Capture = @ptrCast(@alignCast(ctx));
        std.debug.assert(self.result == null);
        std.debug.assert(std.mem.eql(u8, self.expected_input, result.input_query));
        self.result = result;
        self.result.?.input_query = &.{};
    }
};

const request_id = [8]u8{ 1, 2, 3, 4, 5, 6, 7, 8 };

fn runDeliveryCase(scenario: enum { local, upstream, canceled_before, canceled_after }) !void {
    const local = scenario == .local;
    const canceled = scenario == .canceled_before or scenario == .canceled_after;
    const allocator = std.testing.allocator;
    const packet = try fixtures.buildDnsQuery(allocator, 0x1234, "delivery.example", 1);
    defer allocator.free(packet);
    // A header with no question produces a local FORMERR without an upstream submission.
    if (local) std.mem.writeInt(u16, packet[4..6], 0, .big);
    var delivery: Delivery = .{};
    var capture = Capture{ .expected_input = packet };
    defer if (capture.result) |*result| result.deinit();

    var driver = fixtures.FakeAsyncDriver{
        .mode = .ok,
        .rcode = 3,
        .delay_ns = if (canceled) 60 * std.time.ns_per_s else 0,
    };
    var drivers = [_]fixtures.async_driver_mod.AsyncDriver{driver.asDriver()};
    var server = fixtures.makeServer("doh-delivery", allocator, &drivers);
    defer server.deinit();
    var dispatcher = try fixtures.makeAsyncDispatcher(allocator, &server);
    defer dispatcher.refresh_queue.deinit();
    const flag = try async_types.CancelFlag.create(allocator, scenario == .canceled_before);
    defer flag.release();

    var result = execute.execute(.{
        .allocator = allocator,
        .dispatcher = &dispatcher,
        .listener_name = "doh-delivery",
        .source_addr = std.mem.zeroes(fixtures.dns_resolve.Address),
        .request_id = request_id,
        .request = .{
            .protocol = .http2,
            .method = .post,
            .path = "/dns-query",
            .content_type = "application/dns-message",
            .body = packet,
        },
        .cancel_flag = flag,
        .post_ownership = .borrowed,
        .callback_context = &delivery,
        .upstream_completion_callback = Delivery.publish,
        .inline_callback_context = &capture,
        .inline_result_callback = Capture.accept,
    });
    switch (result) {
        .submitted => {},
        .local_response => |*response| {
            response.deinit();
            return error.UnexpectedLocalHttpResponse;
        },
    }

    if (local) {
        try std.testing.expect(!delivery.ready.isSet());
    } else {
        try std.testing.expect(capture.result == null);
        if (scenario == .canceled_after) flag.cancel();
        try delivery.ready.waitTimeout(std.testing.io, .{
            .duration = .{ .raw = .fromSeconds(5), .clock = .awake },
        });
        defer delivery.op.finishOnOwner();
        switch (delivery.op.resumeOnOwner(delivery.generation, delivery.completion)) {
            .final => |final| Capture.accept(&capture, final),
            .pending_upstream => return error.UnexpectedContinuation,
        }
    }
    const delivered = capture.result orelse return error.MissingResult;
    try std.testing.expectEqualSlices(u8, &request_id, &delivered.request_id);
    if (canceled) {
        try std.testing.expectEqual(async_types.ResultKind.failed, delivered.kind);
        try std.testing.expectEqual(error.Canceled, delivered.err.?);
        try std.testing.expectEqual(@as(usize, 0), delivered.response_body.slice().len);
    } else {
        try std.testing.expectEqual(async_types.ResultKind.ok, delivered.kind);
        const header = try fixtures.dns.parseHeader(delivered.response_body.slice());
        try std.testing.expectEqual(@as(u16, 0x1234), header.id);
        try std.testing.expectEqual(@as(u4, if (local) 1 else 3), header.rcode);
    }
}

test "ingress.doh completion: local DNS result uses inline callback and transfers body" {
    try runDeliveryCase(.local);
}

test "ingress.doh completion: owner resumes raw upstream completion and transfers body" {
    try runDeliveryCase(.upstream);
}

test "ingress.doh completion: cancellation publishes once to the owner" {
    try runDeliveryCase(.canceled_before);
    try runDeliveryCase(.canceled_after);
}
