// Ingress doh http2 response ownership tests.

const std = @import("std");
const ti = @import("wizdns").internals;

const h2_stream_state = ti.ingress.doh.h2_stream_state;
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

test "ingress.doh.http2: stream rejects excessive and duplicate request headers" {
    var state = h2_stream_state.StreamState.init(std.testing.allocator, 1);
    defer state.deinit();

    try state.applyHeader(":method", "POST");
    try std.testing.expectError(error.DuplicateHeader, state.applyHeader(":method", "GET"));

    state.deinit();
    state = h2_stream_state.StreamState.init(std.testing.allocator, 2);
    for (0..request_limits.MAX_HEADER_FIELDS) |_| {
        try state.applyHeader("x", "");
    }
    try std.testing.expectError(error.TooManyHeaders, state.applyHeader("x", ""));

    state.deinit();
    state = h2_stream_state.StreamState.init(std.testing.allocator, 3);
    const oversized = try std.testing.allocator.alloc(u8, request_limits.MAX_HEADER_BYTES);
    defer std.testing.allocator.free(oversized);
    @memset(oversized, 'x');
    try std.testing.expectError(error.HeadersTooLarge, state.applyHeader("x", oversized));
}

test "ingress.doh.http2: stream body uses inline storage before heap fallback" {
    var state = h2_stream_state.StreamState.init(std.testing.allocator, 1);
    defer state.deinit();

    try state.appendBody("abc");
    try std.testing.expectEqualStrings("abc", state.bodySlice());
    try std.testing.expect(!state.body_on_heap);

    var large: [request_limits.INLINE_BODY_BYTES]u8 = undefined;
    @memset(large[0..], 'x');
    try state.appendBody(&large);
    try std.testing.expectEqual(3 + large.len, state.bodySlice().len);
    try std.testing.expectEqualStrings("abc", state.bodySlice()[0..3]);
    try std.testing.expectEqualSlices(u8, &large, state.bodySlice()[3..]);
    try std.testing.expect(state.body_on_heap);
}

test "ingress.doh.http2: stream body rejects payload beyond policy limit" {
    var state = h2_stream_state.StreamState.init(std.testing.allocator, 1);
    defer state.deinit();

    const too_large = try std.testing.allocator.alloc(u8, request_limits.MAX_BODY_BYTES + 1);
    defer std.testing.allocator.free(too_large);
    @memset(too_large, 'x');

    try std.testing.expectError(error.BodyTooLarge, state.appendBody(too_large));
    try std.testing.expectEqual(@as(usize, 0), state.bodySlice().len);
}

test "ingress.doh.http2: stream destruction releases request state before slot reuse" {
    var state = h2_stream_state.StreamState.init(std.testing.allocator, 1);
    defer state.deinit();

    try state.applyHeader(":method", "POST");
    try state.applyHeader(":path", "/dns-query?dns=EjQBAA");
    try state.applyHeader("content-type", "application/json");
    try state.appendBody("abc");

    state.deinit();
    state = h2_stream_state.StreamState.init(std.testing.allocator, 9);

    try std.testing.expectEqual(@as(i32, 9), state.stream_id);
    try std.testing.expect(state.method == null);
    try std.testing.expect(state.pathSlice() == null);
    try std.testing.expect(state.contentTypeSlice() == null);
    try std.testing.expectEqual(@as(usize, 0), state.bodySlice().len);
    try std.testing.expect(!state.body_on_heap);
    try std.testing.expect(!state.inflight_query);
    try std.testing.expectEqual(@as(usize, 0), state.header_count);
    try std.testing.expectEqual(@as(usize, 0), state.headers_size);
}

test "ingress.doh.http2: stream destruction cancels attached query operation" {
    var state = h2_stream_state.StreamState.init(std.testing.allocator, 1);
    defer state.deinit();

    var counter = CancelCounter{};
    const flag = try state.ensureCancelFlag();
    flag.attachCancel(&counter, CancelCounter.cancel, CancelCounter.retain, CancelCounter.release);

    state.deinit();
    state = h2_stream_state.StreamState.init(std.testing.allocator, 3);

    try std.testing.expectEqual(@as(usize, 1), counter.count);
    try std.testing.expect(state.cancel_requested == null);
}
