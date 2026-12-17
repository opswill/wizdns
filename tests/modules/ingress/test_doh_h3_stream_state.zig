// Ingress doh h3 stream state tests.

const std = @import("std");
const ti = @import("wizdns").internals;

const h3_stream_state = ti.ingress.doh.h3_stream_state;
const request_limits = ti.ingress.doh.request_limits;

const CancelCounter = struct {
    count: usize = 0,

    fn cancel(ctx: *anyopaque) void {
        const self: *CancelCounter = @ptrCast(@alignCast(ctx));
        self.count += 1;
    }

    fn retain(_: *anyopaque) void {}

    fn release(_: *anyopaque) void {}
};

test "ingress.doh.h3.stream_state: exposes owned path and content-type slices" {
    var conn_token: u8 = 0;
    var st_value = h3_stream_state.StreamState.init(std.testing.allocator, &conn_token, 11);
    const st = &st_value;
    defer st.deinit();

    try st.applyHeader(":path", "/dns-query?dns=EjQBAA");
    try st.applyHeader("content-type", "application/json");

    try std.testing.expectEqualStrings("/dns-query?dns=EjQBAA", st.pathSlice().?);
    try std.testing.expectEqualStrings("application/json", st.contentTypeSlice().?);

    var defaults_value = h3_stream_state.StreamState.init(std.testing.allocator, &conn_token, 12);

    const defaults = &defaults_value;
    defer defaults.deinit();
    try defaults.applyHeader(":path", "/dns-query");
    try defaults.applyHeader("content-type", "application/dns-message");
    try std.testing.expectEqualStrings("/dns-query", defaults.pathSlice().?);
    try std.testing.expectEqualStrings("application/dns-message", defaults.contentTypeSlice().?);
    try std.testing.expect(defaults.path_owned == null);
    try std.testing.expect(defaults.content_type_owned == null);
}

test "ingress.doh.h3.stream_state: rejects duplicate request metadata" {
    var conn_token: u8 = 0;
    var st_value = h3_stream_state.StreamState.init(std.testing.allocator, &conn_token, 12);
    const st = &st_value;
    defer st.deinit();

    try st.applyHeader(":method", "POST");
    try st.applyHeader(":path", "/dns-query");
    try st.applyHeader("content-type", "application/dns-message");
    try std.testing.expectError(error.DuplicateHeader, st.applyHeader(":method", "GET"));
    try std.testing.expectError(error.DuplicateHeader, st.applyHeader(":path", "/other"));
    try std.testing.expectError(error.DuplicateHeader, st.applyHeader("Content-Type", "application/json"));
}

test "ingress.doh.h3.stream_state: treats HTTP methods as case-sensitive" {
    var conn_token: u8 = 0;
    var st_value = h3_stream_state.StreamState.init(std.testing.allocator, &conn_token, 14);
    const st = &st_value;
    defer st.deinit();

    try st.applyHeader(":method", "post");
    try std.testing.expectEqual(.other, st.method.?);
}

test "ingress.doh.h3.stream_state: formats response content length" {
    var conn_token: u8 = 0;
    var st_value = h3_stream_state.StreamState.init(std.testing.allocator, &conn_token, 13);
    const st = &st_value;
    defer st.deinit();

    try st.setRespContentLength(12345);
    try std.testing.expectEqualStrings("12345", st.respContentLength());
}

test "ingress.doh.h3.stream_state: keeps small request bodies inline and grows to heap" {
    var conn_token: u8 = 0;
    var st_value = h3_stream_state.StreamState.init(std.testing.allocator, &conn_token, 17);
    const st = &st_value;
    defer st.deinit();

    try st.appendBody("abc");
    try std.testing.expectEqualStrings("abc", st.bodySlice());
    try std.testing.expect(!st.body_on_heap);

    var large: [request_limits.INLINE_BODY_BYTES]u8 = undefined;
    @memset(&large, 'x');
    try st.appendBody(large[0..]);
    try std.testing.expect(st.body_on_heap);
    try std.testing.expectEqual(3 + large.len, st.bodySlice().len);
    try std.testing.expectEqualStrings("abc", st.bodySlice()[0..3]);
    try std.testing.expectEqualSlices(u8, &large, st.bodySlice()[3..]);
}

test "ingress.doh.h3.stream_state: rejects request body beyond policy limit" {
    var conn_token: u8 = 0;
    var st_value = h3_stream_state.StreamState.init(std.testing.allocator, &conn_token, 19);
    const st = &st_value;
    defer st.deinit();

    const too_large = try std.testing.allocator.alloc(u8, request_limits.MAX_BODY_BYTES + 1);
    defer std.testing.allocator.free(too_large);
    @memset(too_large, 'x');

    try std.testing.expectError(error.BodyTooLarge, st.appendBody(too_large));
    try std.testing.expectEqual(@as(usize, 0), st.bodySlice().len);
}

test "ingress.doh.h3.stream_state: deinit cancels attached query operation" {
    var conn_token: u8 = 0;
    var counter = CancelCounter{};
    {
        var st_value = h3_stream_state.StreamState.init(std.testing.allocator, &conn_token, 23);
        const st = &st_value;
        defer st.deinit();
        const flag = try st.ensureCancelFlag();
        flag.attachCancel(&counter, CancelCounter.cancel, CancelCounter.retain, CancelCounter.release);
    }

    try std.testing.expectEqual(@as(usize, 1), counter.count);
}

test "ingress.doh.h3: shared stream exhaustion leaves the connection index empty" {
    const slots = ti.runtime.listener.quic_streams;
    const State = h3_stream_state.StreamState;
    const Conn = struct { streams: slots.Index(State) };
    var failing = std.testing.FailingAllocator.init(std.testing.allocator, .{});
    var storage = try slots.Storage(State).init(failing.allocator(), 1);
    defer storage.deinit();
    var other = slots.Index(State).init(&storage);
    defer other.deinit();
    var conn: Conn = .{ .streams = slots.Index(State).init(&storage) };
    defer conn.streams.deinit();
    _ = try other.acquire(&other, 0);
    failing.fail_index = failing.alloc_index;
    failing.resize_fail_index = failing.resize_index;
    try std.testing.expectError(error.CapacityExceeded, conn.streams.acquire(&conn, 0));
    try std.testing.expectEqual(0, conn.streams.active.len);
    try std.testing.expectEqual(1, storage.snapshot().used);
    try std.testing.expectEqual(1, storage.snapshot().rejected);
    try std.testing.expect(!failing.has_induced_failure);
}
