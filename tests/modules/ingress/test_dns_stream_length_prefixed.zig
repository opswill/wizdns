// Ingress dns stream length prefixed tests.

const std = @import("std");
const ti = @import("wizdns").internals;

const dns_stream_listener = ti.ingress.dns_stream.length_prefixed;
const ResponseBody = @import("wizdns").runtime.response_body.ResponseBody;
const RuntimeMetrics = @import("wizdns").runtime.metrics.RuntimeMetrics;

const FakePhase = enum {
    reading_len,
    waiting_query,
    writing,
};

const FakeConn = struct {
    response_prefix: [2]u8 = .{ 0, 0 },
    response_prefix_off: usize = 99,
    response_body_owner: ResponseBody = .empty,
    response_body: []const u8 = &[_]u8{},
    response_body_off: usize = 99,
    phase: FakePhase = .reading_len,
    deadline_ns: ?u64 = null,
    cleaned: bool = false,
    closed: std.atomic.Value(bool) = .init(false),
    current_request_id: [8]u8 = @splat(0),
    written: usize = 0,
    calls: usize = 0,
    write_interest: bool = false,
    query_refs: std.atomic.Value(usize) = std.atomic.Value(usize).init(0),

    pub fn cleanupResponse(self: *FakeConn) void {
        self.cleaned = true;
        self.response_body_owner.deinit();
    }

    pub fn setReadInterest(self: *FakeConn) void {
        self.write_interest = false;
    }

    pub fn setWriteInterest(self: *FakeConn) void {
        self.write_interest = true;
    }
};

const FakeRuntime = struct {
    runtime_metrics: RuntimeMetrics = .{},
};

const FakePoller = struct {
    runtime: *FakeRuntime,
};

const ReadPhase = enum {
    reading_len,
    reading_body,
    waiting_query,
    writing,
};

const ReadConn = struct {
    allocator: std.mem.Allocator,
    input: dns_stream_listener.Input = .{},
    closed: std.atomic.Value(bool) = std.atomic.Value(bool).init(false),
    phase: ReadPhase = .reading_body,
    len_buf: [2]u8 = .{ 0, 0 },
    len_off: usize = 0,
    query_len: usize,
    query_off: usize = 0,
    query_buf: ?[]u8,
    deadline_ns: ?u64 = null,
    read_capacity: usize = 0,
    read_calls: usize = 0,
    read_limit: usize = std.math.maxInt(usize),
    wire: []const u8 = &.{},
    wire_off: usize = 0,
    submitted: bool = false,

    pub fn setReadInterest(_: *ReadConn) void {}
    pub fn setWriteInterest(_: *ReadConn) void {}
};

fn fillReadBuffer(conn: *ReadConn, buf: []u8) !usize {
    conn.read_capacity = buf.len;
    conn.read_calls += 1;
    const n = @min(conn.read_limit, buf.len, conn.wire.len - conn.wire_off);
    @memcpy(buf[0..n], conn.wire[conn.wire_off..][0..n]);
    conn.wire_off += n;
    return n;
}

fn submitReadQuery(_: *FakePoller, conn: *ReadConn) void {
    conn.submitted = true;
}

fn updateReadRegistration(_: *FakePoller, _: *ReadConn) !void {}

fn closeReadConnection(_: *FakePoller, conn: *ReadConn, _: anytype, _: []const u8) void {
    conn.closed.store(true, .release);
}

fn failUpdate(_: *FakePoller, _: *FakeConn) !void {
    return error.UpdateFailed;
}

fn markClosed(_: *FakePoller, conn: *FakeConn, _: anytype, _: []const u8) void {
    conn.cleaned = true;
}

test "ingress.dns_stream.length_prefixed: prepares length-prefixed response" {
    var conn = FakeConn{};
    var body = ResponseBody.borrowed("abcd");
    try dns_stream_listener.beginLengthPrefixedResponseBody(FakeConn, &conn, &body, 1234);

    try std.testing.expect(conn.cleaned);
    try std.testing.expectEqual(@as(u16, 4), std.mem.readInt(u16, &conn.response_prefix, .big));
    try std.testing.expectEqual(@as(usize, 0), conn.response_prefix_off);
    try std.testing.expectEqualStrings("abcd", conn.response_body);
    try std.testing.expectEqual(@as(usize, 0), conn.response_body_off);
    try std.testing.expectEqual(FakePhase.writing, conn.phase);
    try std.testing.expectEqual(@as(?u64, 1234), conn.deadline_ns);
    try std.testing.expect(conn.write_interest);
}

test "DNS stream short writes resume across the prefix and TLS read backpressure" {
    const Driver = struct {
        fn write(conn: *FakeConn, bytes: []const u8) !usize {
            conn.calls += 1;
            switch (conn.calls) {
                1 => return error.Interrupted,
                3 => return error.WouldBlockRead,
                5 => return error.WouldBlock,
                else => {},
            }
            const expected = "\x00\x04abcd";
            try std.testing.expectEqualStrings(expected[conn.written..], bytes);
            const n = @min(bytes.len, if (conn.written == 0) @as(usize, 1) else 2);
            conn.written += n;
            return n;
        }

        fn update(_: *FakePoller, _: *FakeConn) !void {}
        fn close(_: *FakePoller, _: *FakeConn, _: anytype, _: []const u8) void {
            unreachable;
        }
    };
    var runtime: FakeRuntime = .{};
    var poller: FakePoller = .{ .runtime = &runtime };
    var conn: FakeConn = .{};
    var body = ResponseBody.borrowed("abcd");
    try dns_stream_listener.beginLengthPrefixedResponseBody(FakeConn, &conn, &body, 1234);
    for ([_]usize{ 1, 3, 6 }) |written| {
        dns_stream_listener.driveLengthPrefixedWritable(FakePoller, FakeConn, &poller, &conn, "test.stream", "tcp", Driver.write, Driver.update, Driver.close);
        try std.testing.expectEqual(written, conn.written);
        try std.testing.expectEqual(written == 3, conn.write_interest);
        try std.testing.expectEqual(if (written == 6) FakePhase.reading_len else FakePhase.writing, conn.phase);
    }
}

test "ingress.dns_stream.length_prefixed: moves response body owner" {
    var conn = FakeConn{};
    const bytes = try std.testing.allocator.dupe(u8, "owned");
    var body = ResponseBody.allocatorOwned(std.testing.allocator, bytes);
    defer body.deinit();
    defer conn.response_body_owner.deinit();
    try dns_stream_listener.beginLengthPrefixedResponseBody(FakeConn, &conn, &body, 1234);

    try std.testing.expect(std.meta.activeTag(body) == .empty);
    try std.testing.expectEqualStrings("owned", conn.response_body);
}

test "ingress.dns_stream.length_prefixed: rejects response larger than DNS TCP frame" {
    var conn = FakeConn{};
    const body = try std.testing.allocator.alloc(u8, std.math.maxInt(u16) + 1);
    defer std.testing.allocator.free(body);

    var response_body = ResponseBody.borrowed(body);
    try std.testing.expectError(error.ResponseTooLarge, dns_stream_listener.beginLengthPrefixedResponseBody(FakeConn, &conn, &response_body, 1234));
    try std.testing.expect(!conn.cleaned);
    try std.testing.expectEqual(FakePhase.reading_len, conn.phase);
}

test "ingress.dns_stream.length_prefixed: failed wait registration rolls back query reference" {
    var runtime = FakeRuntime{};
    var poller = FakePoller{ .runtime = &runtime };
    var conn = FakeConn{};

    try std.testing.expect(!dns_stream_listener.beginAsyncQueryWait(&poller, &conn, failUpdate, markClosed));
    try std.testing.expect(conn.cleaned);
    try std.testing.expectEqual(@as(usize, 0), conn.query_refs.load(.acquire));
    try std.testing.expectEqual(@as(usize, 0), runtime.runtime_metrics.inflight_jobs.load(.acquire));
}

test "ingress.dns_stream.length_prefixed: buffered frames remain separate through query wait" {
    var runtime = FakeRuntime{};
    var poller = FakePoller{ .runtime = &runtime };
    const storage = try std.testing.allocator.alloc(u8, 32);
    defer std.testing.allocator.free(storage);
    var conn = ReadConn{
        .allocator = std.testing.allocator,
        .query_len = 12,
        .query_buf = storage,
        .wire = &(@as([12]u8, @splat(0xaa)) ++ [_]u8{ 0, 12 } ++ @as([12]u8, @splat(0xbb))),
    };

    try std.testing.expect(dns_stream_listener.driveLengthPrefixedReadable(
        FakePoller,
        ReadConn,
        &poller,
        &conn,
        fillReadBuffer,
        submitReadQuery,
        updateReadRegistration,
        closeReadConnection,
    ));

    try std.testing.expect(conn.submitted);
    try std.testing.expectEqual(1, conn.read_calls);
    try std.testing.expectEqual(conn.query_len, conn.query_off);
    try std.testing.expectEqualSlices(u8, &@as([12]u8, @splat(0xaa)), conn.query_buf.?[0..12]);
    try std.testing.expect(conn.input.hasBuffered());
    conn.phase = .waiting_query;
    try std.testing.expect(!dns_stream_listener.driveLengthPrefixedReadable(FakePoller, ReadConn, &poller, &conn, fillReadBuffer, submitReadQuery, updateReadRegistration, closeReadConnection));
    try std.testing.expectEqual(1, conn.read_calls);
    conn.phase = .reading_len;
    try std.testing.expect(dns_stream_listener.driveLengthPrefixedReadable(FakePoller, ReadConn, &poller, &conn, fillReadBuffer, submitReadQuery, updateReadRegistration, closeReadConnection));
    try std.testing.expectEqualSlices(u8, &@as([12]u8, @splat(0xbb)), conn.query_buf.?[0..12]);
    try std.testing.expectEqual(1, conn.read_calls);
    try std.testing.expect(!conn.input.hasBuffered());
}

test "ingress.dns_stream.length_prefixed: buffered read errors never replay consumed bytes" {
    const Reader = struct {
        data: []const u8 = "old",
        failure: ?anyerror = null,
        pub fn read(self: *@This(), target: []u8) !usize {
            if (self.failure) |err| return err;
            const n = @min(self.data.len, target.len);
            @memcpy(target[0..n], self.data[0..n]);
            self.data = self.data[n..];
            return n;
        }
    };
    for ([_]anyerror{ error.WouldBlockRead, error.WouldBlockWrite, error.Interrupted }) |failure| {
        var input: dns_stream_listener.Input = .{};
        var reader: Reader = .{};
        var target: [3]u8 = undefined;
        try std.testing.expectEqual(3, try input.read(&reader, &target, Reader.read));
        reader.failure = failure;
        try std.testing.expectError(failure, input.read(&reader, &target, Reader.read));
        try std.testing.expect(!input.hasBuffered());
        reader.failure = null;
        reader.data = "new";
        try std.testing.expectEqual(3, try input.read(&reader, &target, Reader.read));
        try std.testing.expectEqualStrings("new", &target);
        try std.testing.expectEqual(0, try input.read(&reader, &target, Reader.read));
    }
}

test "ingress.dns_stream.length_prefixed: large reads use the query buffer directly" {
    var input: dns_stream_listener.Input = .{};
    const data: [8192]u8 = @splat(0xaa);
    var conn: ReadConn = .{ .allocator = std.testing.allocator, .query_len = data.len, .query_buf = null, .wire = &data };
    var target: [8192]u8 = undefined;
    try std.testing.expectEqual(target.len, try input.read(&conn, &target, fillReadBuffer));
    try std.testing.expectEqual(target.len, conn.read_capacity);
    try std.testing.expectEqual(1, conn.read_calls);
    try std.testing.expectEqualSlices(u8, &data, &target);
    try std.testing.expect(!input.hasBuffered());
}

test "ingress.dns_stream.length_prefixed: split prefixes and bodies preserve full DNS frame limits" {
    const a = std.testing.allocator;
    for ([_]usize{ 12, 4096, 65535 }) |length| {
        const wire = try a.alloc(u8, length + 2);
        defer a.free(wire);
        std.mem.writeInt(u16, wire[0..2], @intCast(length), .big);
        @memset(wire[2..], 0xaa);
        for ([_]usize{ 1, 3, 4096 }) |fragment| {
            var runtime = FakeRuntime{};
            var poller = FakePoller{ .runtime = &runtime };
            var conn: ReadConn = .{ .allocator = a, .phase = .reading_len, .query_len = 0, .query_buf = null, .wire = wire, .read_limit = fragment };
            defer if (conn.query_buf) |buffer| a.free(buffer);
            try std.testing.expect(dns_stream_listener.driveLengthPrefixedReadable(FakePoller, ReadConn, &poller, &conn, fillReadBuffer, submitReadQuery, updateReadRegistration, closeReadConnection));
            try std.testing.expect(conn.submitted and !conn.closed.load(.acquire));
            try std.testing.expectEqual(length, conn.query_off);
            try std.testing.expectEqualSlices(u8, wire[2..], conn.query_buf.?[0..length]);
            try std.testing.expect(!conn.input.hasBuffered());
        }
    }
}
