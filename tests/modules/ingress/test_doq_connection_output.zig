// DoQ pending-output queue tests.

const std = @import("std");
const ti = @import("wizdns").internals;
const doq = ti.ingress.doq;
const output = doq.connection_output;
const intrusive_list = @import("wizdns").runtime.intrusive_list;
const ResponseBody = @import("wizdns").runtime.response_body.ResponseBody;

test "ingress.doq: response storage remains owned until every submitted byte is acknowledged" {
    var conn_token: u8 = 0;
    var st_value = doq.stream.StreamState.init(std.testing.allocator, &conn_token, 7);
    const st = &st_value;
    defer st.deinit();

    const bytes = try std.testing.allocator.dupe(u8, "dns-response");
    var body = ResponseBody.allocatorOwned(std.testing.allocator, bytes);
    defer body.deinit();
    try st.setResponseBody(&body);
    st.out_off = st.out_prefix_len + st.out_body.slice().len;

    try std.testing.expect(st.acknowledgeResponse(0, 4));
    try std.testing.expect(st.out_ready);
    try std.testing.expectEqualStrings("dns-response", st.out_body.slice());

    const remaining = st.out_off - st.out_acked;
    try std.testing.expect(st.acknowledgeResponse(@intCast(st.out_acked), @intCast(remaining)));
    try std.testing.expect(!st.out_ready);
    try std.testing.expectEqual(@as(usize, 0), st.out_body.slice().len);
}

test "ingress.doq: response acknowledgement rejects unsent ranges" {
    var conn_token: u8 = 0;
    var st_value = doq.stream.StreamState.init(std.testing.allocator, &conn_token, 9);
    const st = &st_value;
    defer st.deinit();

    const bytes = try std.testing.allocator.dupe(u8, "dns-response");
    var body = ResponseBody.allocatorOwned(std.testing.allocator, bytes);
    defer body.deinit();
    try st.setResponseBody(&body);
    st.out_off = 3;

    try std.testing.expect(!st.acknowledgeResponse(0, 4));
    try std.testing.expect(st.out_ready);
}

test "ingress.doq: stable output nodes coalesce unlink and reuse without allocator or stream map" {
    const Stream = struct {
        stream_id: i64,
        output_queued: bool = false,
        output_link: intrusive_list.Link(@This()) = .{},
        out_ready: bool = true,
    };
    const Connection = struct {
        pending_output: intrusive_list.List(Stream, "output_link") = .{},
    };
    var conn: Connection = .{};
    var streams: [257]Stream = undefined;
    for (&streams, 0..) |*stream, index| stream.* = .{ .stream_id = @intCast(index * 4) };
    for (0..streams.len) |index| {
        const stream = &streams[(index * 17) % streams.len];
        output.queuePendingOutput(&conn, stream);
        output.queuePendingOutput(&conn, stream);
    }
    try std.testing.expectEqual(streams.len, conn.pending_output.len);
    const canceled = [_]usize{ 0, (128 * 17) % streams.len, (256 * 17) % streams.len };
    for (canceled) |index| {
        const stream = &streams[index];
        output.forgetPendingOutput(&conn, stream);
        output.forgetPendingOutput(&conn, stream);
        try std.testing.expect(!stream.output_queued);
        try std.testing.expect(stream.output_link.prev == null and stream.output_link.next == null);
        stream.out_ready = false;
        output.queuePendingOutput(&conn, stream);
    }
    try std.testing.expectEqual(streams.len - canceled.len, conn.pending_output.len);
    for (canceled) |index| {
        streams[index].stream_id += 1028;
        streams[index].out_ready = true;
        output.queuePendingOutput(&conn, &streams[index]);
    }
    for (0..streams.len) |index| {
        const position = (index * 17) % streams.len;
        if (std.mem.indexOfScalar(usize, &canceled, position) != null) continue;
        const stream = conn.pending_output.head.?;
        try std.testing.expect(stream == &streams[position]);
        output.forgetPendingOutput(&conn, stream);
    }
    for (canceled) |index| {
        try std.testing.expect(conn.pending_output.head == &streams[index]);
        output.forgetPendingOutput(&conn, &streams[index]);
    }
    try std.testing.expectEqual(0, conn.pending_output.len);
}

test "ingress.doq: queuing transfers response ownership without allocation and unqueue keeps it until ACK" {
    const Stream = doq.stream.StreamState;
    const Connection = struct { pending_output: intrusive_list.List(Stream, "output_link") = .{} };
    var failing = std.testing.FailingAllocator.init(std.testing.allocator, .{});
    const allocator = failing.allocator();
    var conn: Connection = .{};
    var stream_value = Stream.init(allocator, &conn, 7);
    const stream = &stream_value;
    defer stream.deinit();
    var body = ResponseBody.allocatorOwned(allocator, try allocator.dupe(u8, "dns-response"));
    defer body.deinit();
    failing.fail_index = failing.alloc_index;
    failing.resize_fail_index = failing.resize_index;
    try output.queueResponseBody(&conn, stream, &body);
    try std.testing.expect(body == .empty);
    try std.testing.expect(stream.responded and stream.output_queued);
    try std.testing.expectEqual(1, conn.pending_output.len);
    var duplicate = ResponseBody.borrowed("duplicate");
    try output.queueResponseBody(&conn, stream, &duplicate);
    try std.testing.expect(duplicate == .empty);
    try std.testing.expectEqual(1, conn.pending_output.len);
    output.forgetPendingOutput(&conn, stream);
    try std.testing.expect(stream.out_ready and !stream.output_queued);
    try std.testing.expectEqualStrings("dns-response", stream.out_body.slice());
    stream.out_off = stream.out_prefix_len + stream.out_body.slice().len;
    try std.testing.expect(stream.acknowledgeResponse(0, 2));
    try std.testing.expect(stream.out_ready);
    try std.testing.expect(stream.acknowledgeResponse(2, stream.out_off - 2));
    try std.testing.expect(!stream.out_ready);
    try std.testing.expect(!failing.has_induced_failure);
}

test "ingress.doq: oversized response preserves caller ownership and never queues output" {
    const Stream = doq.stream.StreamState;
    const Connection = struct { pending_output: intrusive_list.List(Stream, "output_link") = .{} };
    var conn: Connection = .{};
    var stream_value = Stream.init(std.testing.allocator, &conn, 7);
    const stream = &stream_value;
    defer stream.deinit();
    var body = ResponseBody.allocatorOwned(std.testing.allocator, try std.testing.allocator.alloc(u8, 65536));
    defer body.deinit();
    const bytes = body.slice();
    try std.testing.expectError(error.ResponseTooLarge, output.queueResponseBody(&conn, stream, &body));
    try std.testing.expectEqual(@intFromPtr(bytes.ptr), @intFromPtr(body.slice().ptr));
    try std.testing.expectEqual(65536, body.slice().len);
    try std.testing.expect(!stream.responded and !stream.out_ready and !stream.output_queued);
    try std.testing.expectEqual(0, conn.pending_output.len);
}

test "ingress.doq: completion for closed stream is discarded without queueing output" {
    const Stream = struct {
        processing: bool = true,
        close_pending: bool = true,
        out_ready: bool = false,
    };
    const Connection = struct {
        const Self = @This();

        streams: std.AutoHashMap(i64, *Stream),
        closed: bool = false,
        queue_calls: usize = 0,
        remove_calls: usize = 0,
        finish_calls: usize = 0,

        pub fn markClosed(self: *Self) void {
            self.closed = true;
        }

        pub fn requestFlush(_: *Self) void {}

        pub fn finishPendingJob(self: *Self) void {
            self.finish_calls += 1;
        }

        pub fn queueResponseBody(self: *Self, _: *Stream, _: anytype) !void {
            self.queue_calls += 1;
        }

        pub fn dropStream(_: *Self, _: i64) !void {}

        pub fn removeStream(self: *Self, stream_id: i64) void {
            self.remove_calls += 1;
            _ = self.streams.remove(stream_id);
        }
    };

    var stream = Stream{};
    var conn = Connection{ .streams = std.AutoHashMap(i64, *Stream).init(std.testing.allocator) };
    defer conn.streams.deinit();
    try conn.streams.put(7, &stream);

    const bytes = try std.testing.allocator.dupe(u8, "dns-response");
    var body = ResponseBody.allocatorOwned(std.testing.allocator, bytes);
    defer body.deinit();
    var drained: std.ArrayList(ti.ingress.quic.result_mailbox.Mailbox.Message) = .empty;
    defer {
        for (drained.items) |*event| event.payload.terminal.response_body.deinit();
        drained.deinit(std.testing.allocator);
    }
    try drained.append(std.testing.allocator, .{ .ticket = .{ .incarnation = 1, .slot = 0, .generation = 1 }, .payload = .{ .terminal = .{
        .conn = &conn,
        .stream_id = 7,
        .request_id = "DOQTEST1".*,
        .outcome = .ok,
        .response_body = body,
    } } });
    _ = ResponseBody.moveFrom(&body);

    doq.result_processor.processResults(Connection, drained.items);
    try std.testing.expect(!conn.closed);

    try std.testing.expectEqual(@as(usize, 0), conn.queue_calls);
    try std.testing.expectEqual(@as(usize, 1), conn.remove_calls);
    try std.testing.expectEqual(@as(usize, 1), conn.finish_calls);
    drained.clearRetainingCapacity();
    var late = ResponseBody.allocatorOwned(std.testing.allocator, try std.testing.allocator.dupe(u8, "late"));
    defer late.deinit();
    try drained.append(std.testing.allocator, .{
        .ticket = .{ .incarnation = 1, .slot = 0, .generation = 2 },
        .payload = .{ .terminal = .{
            .conn = &conn,
            .stream_id = 999,
            .request_id = "DOQTEST2".*,
            .outcome = .drop,
            .response_body = late,
        } },
    });
    _ = ResponseBody.moveFrom(&late);
    doq.result_processor.processResults(Connection, drained.items);
    try std.testing.expect(!conn.closed);
    try std.testing.expectEqual(@as(usize, 2), conn.finish_calls);
}
