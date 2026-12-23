// Ingress doh stream router ALPN mapping tests.

const std = @import("std");
const ti = @import("wizdns").internals;

const stream_router = ti.ingress.doh.stream_router;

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

test "ingress.doh.stream: failed rebind unregisters the socket and rolls back the index" {
    const runtime = @import("wizdns").runtime;
    const index = runtime.listener.connection_index;
    const Backend = struct {
        removed: ?usize = null,
        pub fn unregister(self: *@This(), slot: usize) void {
            std.debug.assert(self.removed == null);
            self.removed = slot;
        }
        pub fn rebind(_: *@This(), _: usize, _: usize, _: *anyopaque, _: u8) !void {
            return error.UnknownRegistration;
        }
    };
    const Conn = struct {
        owner_poller: ?*anyopaque = null,
        socket_owned: bool = true,
        slot_index: ?usize = null,
        tls_session: struct { socket_fd: usize = 1 } = .{},
        link: runtime.intrusive_list.Link(@This()) = .{},
    };
    const Loop = struct {
        connections_index: index.Index,
        event_backend: Backend = .{},
        all_conns: runtime.intrusive_list.List(Conn, "link") = .{},
    };
    for (0..2) |capacity| {
        const storage = try index.Storage.create(std.testing.allocator, capacity);
        defer storage.destroy();
        var loop = Loop{ .connections_index = index.Index.initShared(storage) };
        var conn = Conn{};
        const expected = if (capacity == 0) error.CapacityExceeded else error.UnknownRegistration;
        try std.testing.expectError(expected, ti.ingress.doh.stream_handoff.rebind(&loop, &conn, 7, 1));
        try std.testing.expectEqual(@as(?usize, 7), loop.event_backend.removed);
        try std.testing.expect(!conn.socket_owned and conn.slot_index == null);
        try std.testing.expect(loop.all_conns.len == 0 and storage.used == 0);
    }
}
