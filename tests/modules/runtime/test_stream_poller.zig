// Runtime stream poller tests.

const std = @import("std");
const wizdns = @import("wizdns");

const ConnectionIndex = wizdns.runtime.listener.connection_index.Index;
const stream_poller = wizdns.runtime.listener.stream_poller;
const compat_poll = wizdns.platform.compat.poll;
const compat_socket = wizdns.platform.compat.socket;

const FakeOwner = struct {
    allocator: std.mem.Allocator,
    destroyed: *bool,

    pub fn destroy(self: *FakeOwner) void {
        self.destroyed.* = true;
        self.allocator.destroy(self);
    }
};

const FakeConn = struct {
    socket_owned: bool = true,
    all_link: wizdns.runtime.intrusive_list.Link(@This()) = .{},
    slot_index: ?usize = null,
    closed: std.atomic.Value(bool) = std.atomic.Value(bool).init(false),
    query_refs: std.atomic.Value(usize) = std.atomic.Value(usize).init(0),
    reaped: std.atomic.Value(bool) = std.atomic.Value(bool).init(false),
    deadline_ns: ?u64 = null,
    allocator: std.mem.Allocator,
    response_owner: ?*FakeOwner = null,
    response_body: []const u8 = &[_]u8{},
    response_body_off: usize = 0,
    response_prefix_off: usize = 0,
    query_buf: ?[]u8 = null,
    destroy_count: ?*usize = null,
    transport_close_count: ?*usize = null,
};

const FakeBackend = struct {
    interest: i16 = 0,
    connections: [257]?*FakeConn = @splat(null),
    reject_adopt: bool = false,
    reject_modify: bool = false,
    unregistered: usize = 0,
    pub fn adopt(self: *@This(), _: compat_socket.socket_t, conn: *FakeConn) !usize {
        if (self.reject_adopt) return error.RejectedAdoption;
        for (&self.connections, 0..) |*entry, slot| {
            if (entry.* != null) continue;
            entry.* = conn;
            return slot;
        }
        return error.CapacityExceeded;
    }
    pub fn connection(self: *@This(), comptime T: type, slot: usize) ?*T {
        return self.connections[slot];
    }
    pub fn modify(self: *@This(), _: compat_socket.socket_t, _: usize, interest: i16) !void {
        if (self.reject_modify) return error.RejectedInterest;
        self.interest = interest;
    }
    pub fn unregister(self: *@This(), slot: usize) void {
        self.connections[slot] = null;
        self.unregistered += 1;
    }
};

const FakePoller = struct {
    event_backend: FakeBackend = .{},
    allocator: std.mem.Allocator,
    poller_id: usize = 0,
    all_conns: wizdns.runtime.intrusive_list.List(FakeConn, "all_link") = .{},
    connections_index: ConnectionIndex,
    finalized: usize = 0,
};

fn initPoller(allocator: std.mem.Allocator, capacity: usize) !FakePoller {
    return .{ .allocator = allocator, .connections_index = ConnectionIndex.initShared(try wizdns.runtime.listener.connection_index.Storage.create(allocator, capacity)) };
}

fn deinitPoller(poller: *FakePoller) void {
    while (poller.all_conns.head) |conn| stream_poller.removeActiveConnection(poller, conn);
    poller.connections_index.storage.destroy();
}

fn destroyConn(conn: *FakeConn) void {
    if (conn.destroy_count) |count| count.* += 1;
}

fn transportClose(conn: *FakeConn) void {
    if (conn.transport_close_count) |count| count.* += 1;
}

fn finalizeConn(poller: *FakePoller, conn: *FakeConn) void {
    poller.finalized += 1;
    stream_poller.finalizeClosedConnection(poller, conn, destroyConn);
}

test "runtime.stream_poller: poll registration uses the native owner slot" {
    var poller = try initPoller(std.testing.allocator, 2);
    defer deinitPoller(&poller);

    var conn1 = FakeConn{ .allocator = std.testing.allocator };
    var conn2 = FakeConn{ .allocator = std.testing.allocator };

    try stream_poller.appendActiveConnection(&poller, &conn1, @as(compat_socket.socket_t, 11), true, @intCast(compat_poll.POLL.IN));
    try stream_poller.appendActiveConnection(&poller, &conn2, @as(compat_socket.socket_t, 12), true, @intCast(compat_poll.POLL.OUT));

    try std.testing.expectEqual(@as(usize, 2), poller.all_conns.len);
    try std.testing.expectEqual(@as(?usize, 0), conn1.slot_index);
    try std.testing.expectEqual(@as(?usize, 1), conn2.slot_index);

    stream_poller.removePollSlot(&poller, &conn2);
    try std.testing.expectEqual(@as(?usize, null), conn2.slot_index);
    try std.testing.expect(poller.event_backend.connection(FakeConn, 1) == null);

    try stream_poller.updatePollRegistration(&poller, &conn2, @as(compat_socket.socket_t, 13), true, @intCast(compat_poll.POLL.IN));
    try std.testing.expectEqual(@as(?usize, 1), conn2.slot_index);
    try std.testing.expect(poller.event_backend.connection(FakeConn, 1) == &conn2);
}

test "runtime.stream_poller: zero-interest registration keeps existing slot" {
    var poller = try initPoller(std.testing.allocator, 2);
    defer deinitPoller(&poller);

    var conn = FakeConn{ .allocator = std.testing.allocator };

    try stream_poller.appendActiveConnection(&poller, &conn, @as(compat_socket.socket_t, 41), true, @intCast(compat_poll.POLL.IN));
    try std.testing.expectEqual(@as(?usize, 0), conn.slot_index);

    try std.testing.expectEqual(@as(i16, @intCast(compat_poll.POLL.IN)), poller.event_backend.interest);

    // 中文说明：interest=none 仅表示当前阶段不关心读写事件，
    // 不应把连接 slot 从 poller 内部结构里摘掉。
    try stream_poller.updatePollRegistration(&poller, &conn, @as(compat_socket.socket_t, 41), false, 0);
    try std.testing.expectEqual(@as(?usize, 0), conn.slot_index);
    try std.testing.expect(poller.event_backend.connection(FakeConn, conn.slot_index.?) == &conn);
    try std.testing.expectEqual(@as(i16, 0), poller.event_backend.interest);

    try stream_poller.updatePollRegistration(&poller, &conn, @as(compat_socket.socket_t, 41), true, @intCast(compat_poll.POLL.OUT));
    try std.testing.expectEqual(@as(i16, @intCast(compat_poll.POLL.OUT)), poller.event_backend.interest);
    try std.testing.expectEqual(@as(?usize, 0), conn.slot_index);
}

test "runtime.stream_poller: finalizeClosedConnection removes active conn exactly once" {
    var poller = try initPoller(std.testing.allocator, 2);
    defer deinitPoller(&poller);

    var destroyed: usize = 0;
    var conn = FakeConn{
        .allocator = std.testing.allocator,
        .destroy_count = &destroyed,
    };

    try stream_poller.appendActiveConnection(&poller, &conn, @as(compat_socket.socket_t, 21), false, 0);
    conn.closed.store(true, .release);

    stream_poller.finalizeClosedConnection(&poller, &conn, destroyConn);
    stream_poller.finalizeClosedConnection(&poller, &conn, destroyConn);

    try std.testing.expectEqual(@as(usize, 1), destroyed);
    try std.testing.expectEqual(@as(usize, 0), poller.all_conns.len);
    try std.testing.expect(conn.reaped.load(.acquire));
}

test "runtime.stream_poller: removing an untracked connection cannot remove another connection" {
    var poller = try initPoller(std.testing.allocator, 2);
    defer deinitPoller(&poller);

    var conn1 = FakeConn{ .allocator = std.testing.allocator };
    var conn2 = FakeConn{ .allocator = std.testing.allocator };

    try stream_poller.appendActiveConnection(&poller, &conn1, @as(compat_socket.socket_t, 51), false, 0);
    try stream_poller.appendActiveConnection(&poller, &conn2, @as(compat_socket.socket_t, 52), false, 0);

    stream_poller.removeActiveConnection(&poller, &conn1);
    try std.testing.expectEqual(@as(usize, 1), poller.all_conns.len);
    try std.testing.expect(poller.all_conns.head.? == &conn2);

    stream_poller.removeActiveConnection(&poller, &conn1);
    try std.testing.expectEqual(@as(usize, 1), poller.all_conns.len);
    try std.testing.expect(poller.all_conns.head.? == &conn2);
}

test "runtime.stream_poller: closeConnection clears owned buffers and finalizes" {
    var poller = try initPoller(std.testing.allocator, 2);
    defer deinitPoller(&poller);

    var destroyed: usize = 0;
    var transport_closed: usize = 0;
    var owner_destroyed = false;
    const owner = try std.testing.allocator.create(FakeOwner);
    owner.* = .{
        .allocator = std.testing.allocator,
        .destroyed = &owner_destroyed,
    };

    var conn = FakeConn{
        .allocator = std.testing.allocator,
        .response_owner = owner,
        .response_body = "body",
        .response_body_off = 2,
        .response_prefix_off = 1,
        .query_buf = try std.testing.allocator.dupe(u8, "query"),
        .destroy_count = &destroyed,
        .transport_close_count = &transport_closed,
        .deadline_ns = 123,
    };

    try stream_poller.appendActiveConnection(&poller, &conn, @as(compat_socket.socket_t, 31), true, @intCast(compat_poll.POLL.IN));

    stream_poller.closeConnection(
        &poller,
        &conn,
        "test.scope",
        "tcp",
        "unit-close",
        transportClose,
        finalizeConn,
    );

    try std.testing.expect(conn.closed.load(.acquire));
    try std.testing.expectEqual(@as(usize, 1), poller.finalized);
    try std.testing.expectEqual(@as(usize, 1), transport_closed);
    try std.testing.expectEqual(@as(usize, 1), destroyed);
    try std.testing.expectEqual(@as(usize, 0), poller.all_conns.len);
    try std.testing.expect(owner_destroyed);
    try std.testing.expectEqual(@as(?usize, null), conn.slot_index);
    try std.testing.expectEqual(@as(?u64, null), conn.deadline_ns);
    try std.testing.expectEqual(@as(?*FakeOwner, null), conn.response_owner);
    try std.testing.expectEqual(@as(usize, 0), conn.response_body.len);
    try std.testing.expectEqual(@as(usize, 0), conn.response_body_off);
    try std.testing.expectEqual(@as(usize, 0), conn.response_prefix_off);
    try std.testing.expectEqual(@as(?[]u8, null), conn.query_buf);
}

test "runtime.stream_poller: connection ownership and slot reuse need no allocation after index preparation" {
    const count = 257;
    var failing = std.testing.FailingAllocator.init(std.testing.allocator, .{});
    var poller = try initPoller(failing.allocator(), count);
    defer deinitPoller(&poller);
    failing.fail_index = failing.alloc_index;
    failing.resize_fail_index = failing.resize_index;
    var connections: [count]FakeConn = undefined;
    for (&connections, 0..) |*conn, i| {
        conn.* = .{ .allocator = std.testing.allocator };
        try stream_poller.appendActiveConnection(&poller, conn, @intCast(i + 1), true, @intCast(compat_poll.POLL.IN));
    }
    try std.testing.expectEqual(count, poller.all_conns.len);
    try std.testing.expectEqual(&connections[0], poller.all_conns.head.?);
    try std.testing.expectEqual(&connections[count - 1], poller.all_conns.tail.?);
    for ([_]usize{ 0, 128, 256 }) |index| {
        const conn = &connections[index];
        stream_poller.removePollSlot(&poller, conn);
        stream_poller.removeActiveConnection(&poller, conn);
        stream_poller.removeActiveConnection(&poller, conn);
        try std.testing.expect(conn.all_link.prev == null and conn.all_link.next == null);
        try std.testing.expect(!stream_poller.hasLiveConnPointer(&poller, conn));
    }
    try std.testing.expectEqual(count - 3, poller.all_conns.len);
    for ([_]usize{ 0, 128, 256 }) |index| {
        try stream_poller.appendActiveConnection(&poller, &connections[index], @intCast(index + 1), false, 0);
    }
    try std.testing.expectEqual(count, poller.all_conns.len);
    try std.testing.expectEqual(&connections[1], poller.all_conns.head.?);
    while (poller.all_conns.tail) |conn| {
        stream_poller.removePollSlot(&poller, conn);
        stream_poller.removeActiveConnection(&poller, conn);
    }
    try std.testing.expectEqual(0, poller.connections_index.storage.used);
    try std.testing.expect(!failing.has_induced_failure);
}

test "runtime.stream_poller: shared index exhaustion and native adoption failures roll back connection ownership" {
    for (0..3) |failure| {
        var failing = std.testing.FailingAllocator.init(std.testing.allocator, .{});
        var poller = try initPoller(failing.allocator(), if (failure == 0) 0 else 1);
        defer deinitPoller(&poller);
        var conn: FakeConn = .{ .allocator = std.testing.allocator };
        poller.event_backend.reject_adopt = failure == 1;
        poller.event_backend.reject_modify = failure == 2;
        failing.fail_index = failing.alloc_index;
        failing.resize_fail_index = failing.resize_index;
        try std.testing.expectError(if (failure == 0) error.CapacityExceeded else if (failure == 1) error.RejectedAdoption else error.RejectedInterest, stream_poller.appendActiveConnection(&poller, &conn, 23, true, @intCast(compat_poll.POLL.IN)));
        try std.testing.expectEqual(0, poller.all_conns.len);
        try std.testing.expectEqual(0, poller.connections_index.storage.used);
        try std.testing.expect(conn.slot_index == null);
        try std.testing.expect(conn.all_link.prev == null and conn.all_link.next == null);
        try std.testing.expectEqual(failure != 2, conn.socket_owned);
        try std.testing.expectEqual(@as(usize, @intFromBool(failure == 2)), poller.event_backend.unregistered);
    }
}
