// Ingress doh stream router handoff tests.

const std = @import("std");
const ti = @import("wizdns").internals;

const stream_handoff = ti.ingress.doh.stream_handoff;
const stream_router = ti.ingress.doh.stream_router;

const SubmitProbe = struct {
    calls: usize = 0,
    listener_name: []const u8 = "",
};

fn fakeSubmit(ctx: *anyopaque, job: stream_handoff.ConnectionJob) anyerror!void {
    const probe: *SubmitProbe = @ptrCast(@alignCast(ctx));
    probe.calls += 1;
    probe.listener_name = job.listener_name;
}

fn dummyDispatcher() *@import("wizdns").query.Dispatcher {
    return @ptrFromInt(@alignOf(@import("wizdns").query.Dispatcher));
}

test "ingress.doh.stream.router: maps h2 ALPN and defaults to http1" {
    try std.testing.expectEqual(stream_router.Route.http2, stream_router.routeAlpn("h2"));
    try std.testing.expectEqual(stream_router.Route.http1, stream_router.routeAlpn("http/1.1"));
    try std.testing.expectEqual(stream_router.Route.http1, stream_router.routeAlpn(null));
}

test "ingress.doh.stream.router: TCP ALPN excludes QUIC and preserves configured preference" {
    const Case = struct {
        configured: ?[]const []const u8,
        expected: []const []const u8,
    };
    const cases = [_]Case{
        .{ .configured = null, .expected = &.{ "h2", "http/1.1" } },
        .{ .configured = &.{ "h3", "h2", "http/1.1" }, .expected = &.{ "h2", "http/1.1" } },
        .{ .configured = &.{ "http/1.1", "h3", "h2", "http/1.1", "h2" }, .expected = &.{ "http/1.1", "h2" } },
        .{ .configured = &.{ "h3-29", "h2" }, .expected = &.{"h2"} },
        .{ .configured = &.{"http/1.1"}, .expected = &.{"http/1.1"} },
        .{ .configured = &.{ "h3", "doq" }, .expected = &.{} },
        .{ .configured = &.{}, .expected = &.{} },
    };
    for (cases) |case| {
        var buffer: [2][]const u8 = undefined;
        const actual = stream_router.streamAlpn(case.configured, &buffer);
        try std.testing.expectEqual(case.expected.len, actual.len);
        for (case.expected, actual) |expected, protocol| {
            try std.testing.expectEqualStrings(expected, protocol);
        }
    }
}

test "ingress.doh.stream.handoff: target dispatch preserves job" {
    var probe = SubmitProbe{};
    var target = stream_handoff.Target{
        .context = @ptrCast(&probe),
        .submit_fn = fakeSubmit,
    };

    const job = stream_handoff.ConnectionJob{
        .allocator = std.testing.allocator,
        .tls_session = undefined,
        .dispatcher = dummyDispatcher(),
        .listener_name = "doh-test",
        .peer_addr = std.mem.zeroes(@import("wizdns").platform.compat.dns_resolve.Address),
        .conn_buf = .empty,
    };

    try target.submit(job);

    try std.testing.expectEqual(@as(usize, 1), probe.calls);
    try std.testing.expectEqualStrings("doh-test", probe.listener_name);
}
