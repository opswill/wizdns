// HTTP/2 delayed connection finalization tests.

const std = @import("std");
const wizdns = @import("wizdns");

const closing_wait = wizdns.internals.ingress.doh.h2_closing_wait;

const FakeConn = struct {
    closed: std.atomic.Value(bool) = std.atomic.Value(bool).init(true),
    reaped: std.atomic.Value(bool) = std.atomic.Value(bool).init(false),
    closing_listed: bool = false,
    closing_link: wizdns.runtime.intrusive_list.Link(@This()) = .{},
    pending: bool,
    touch_queued: bool = false,
    finalized: bool = false,

    pub fn hasPendingWork(self: *const FakeConn) bool {
        return self.pending or self.touch_queued;
    }
};

const FakePoller = struct {
    closing_wait: wizdns.runtime.intrusive_list.List(FakeConn, "closing_link") = .{},
};

const ClosingWait = closing_wait.Handler(struct {
    pub const Poller = FakePoller;
    pub const Conn = FakeConn;

    pub fn finalizeConnection(_: *FakePoller, conn: *FakeConn) void {
        std.debug.assert(!conn.closing_listed and conn.closing_link.prev == null and conn.closing_link.next == null);
        std.debug.assert(!conn.finalized);
        conn.finalized = true;
        conn.reaped.store(true, .release);
    }
});

test "ingress.doh.h2: completed connection is removed before finalization" {
    var poller = FakePoller{};
    var conn = FakeConn{ .pending = false };

    ClosingWait.schedule(&poller, &conn);
    ClosingWait.processConn(&poller, &conn);

    try std.testing.expect(conn.finalized);
    try std.testing.expect(!conn.closing_listed);
    try std.testing.expectEqual(@as(usize, 0), poller.closing_wait.len);
}

test "ingress.doh.h2: pending connection remains singly listed" {
    var poller = FakePoller{};
    var conn = FakeConn{ .pending = true };

    ClosingWait.schedule(&poller, &conn);
    ClosingWait.processPoller(&poller);

    try std.testing.expect(!conn.finalized);
    try std.testing.expect(conn.closing_listed);
    try std.testing.expectEqual(@as(usize, 1), poller.closing_wait.len);
    try std.testing.expect(poller.closing_wait.head.? == &conn);
}

test "ingress.doh.h2: queued result touch keeps closed connection alive" {
    var poller = FakePoller{};
    var conn = FakeConn{ .pending = false, .touch_queued = true };

    ClosingWait.schedule(&poller, &conn);
    ClosingWait.processPoller(&poller);
    try std.testing.expect(!conn.finalized);
    try std.testing.expectEqual(@as(usize, 1), poller.closing_wait.len);

    conn.touch_queued = false;
    ClosingWait.processConn(&poller, &conn);
    try std.testing.expect(conn.finalized);
    try std.testing.expectEqual(@as(usize, 0), poller.closing_wait.len);
}

test "ingress.doh.h2: closing nodes retain only pending connections and queued touches through repeated scheduling" {
    var poller: FakePoller = .{};
    var connections: [257]FakeConn = undefined;
    for (&connections) |*conn| {
        conn.* = .{ .pending = true };
        ClosingWait.schedule(&poller, conn);
        ClosingWait.schedule(&poller, conn);
    }
    try std.testing.expectEqual(connections.len, poller.closing_wait.len);
    for (&connections, 0..) |*conn, index| if (index % 2 == 0) {
        conn.pending = false;
    };
    ClosingWait.processPoller(&poller);
    try std.testing.expectEqual(128, poller.closing_wait.len);
    try std.testing.expectEqual(&connections[1], poller.closing_wait.head.?);
    try std.testing.expectEqual(&connections[255], poller.closing_wait.tail.?);
    connections[3].touch_queued = true;
    for (&connections) |*conn| conn.pending = false;
    ClosingWait.processPoller(&poller);
    try std.testing.expectEqual(1, poller.closing_wait.len);
    try std.testing.expectEqual(&connections[3], poller.closing_wait.head.?);
    connections[3].touch_queued = false;
    ClosingWait.processConn(&poller, &connections[3]);
    ClosingWait.processConn(&poller, &connections[3]);
    try std.testing.expectEqual(0, poller.closing_wait.len);
    for (&connections) |*conn| {
        try std.testing.expect(conn.finalized and !conn.closing_listed);
        try std.testing.expect(conn.closing_link.prev == null and conn.closing_link.next == null);
    }
}
