// Outbound stream state lifecycle tests.

const std = @import("std");
const wizdns = @import("wizdns");
const ti = @import("wizdns").internals;

const http1_wire = wizdns.wire.http1;
const dns_client = ti.outbound.dns_client;
const reuse_limits = dns_client.reuse_limits;
const nghttp2 = wizdns.platform.bindings.http2;
const nghttp3 = wizdns.platform.bindings.http3;
const ngtcp2 = wizdns.platform.bindings.quic;
const doh1_http = dns_client.doh1_http;
const doh1_request_context = dns_client.doh1_request_context;
const doh1_request_pool = dns_client.doh1_request_pool;

test "outbound.dns_client: DoH versions retain formatted authority for client lifetime" {
    const allocator = std.testing.allocator;
    for ([_]struct { host: []const u8, port: u16, expected: []const u8 }{
        .{ .host = "2001:db8::1", .port = 443, .expected = "[2001:db8::1]" },
        .{ .host = "2001:db8::1", .port = 8443, .expected = "[2001:db8::1]:8443" },
        .{ .host = "dns.example", .port = 8443, .expected = "dns.example:8443" },
    }) |case| {
        var config = dns_client.protocol.ProtocolConfig{
            .protocol = .doh1,
            .address = "127.0.0.1",
            .port = case.port,
            .tls_config = .{ .server_name = case.host, .insecure_skip_verify = true },
        };
        var h1 = try dns_client.doh1_driver.Doh1AsyncDriver.init(std.testing.io, allocator, config);
        defer h1.asDriver().deinit();
        const header = try allocator.print("Host: {s}\r\n", .{case.expected});
        defer allocator.free(header);
        try std.testing.expect(std.mem.find(u8, h1.client.request_head_prefix, header) != null);
        config.protocol = .doh2;
        config.request_capacity = 8;
        var h2 = try dns_client.doh2_client.DohClient.init(std.testing.io, allocator, config);
        defer h2.deinit();
        try std.testing.expectEqualStrings(case.expected, h2.authority);
        config.protocol = .doh3;
        var h3 = try dns_client.doh3_client.Doh3Client.init(std.testing.io, allocator, config);
        defer h3.deinit();
        try std.testing.expectEqualStrings(case.expected, h3.authority);
    }
}
const doh2_callbacks = dns_client.doh2_callbacks;
const doh2_stream = dns_client.doh2_stream;
const doh2_stream_flow = dns_client.doh2_stream_flow;
const doh2_stream_state = dns_client.doh2_stream_state;
const doh3_request = dns_client.doh3_request;
const doh3_response = dns_client.doh3_response;
const doh3_stream = dns_client.doh3_stream;
const doh3_stream_flow = dns_client.doh3_stream_flow;
const doh3_stream_state = dns_client.doh3_stream_state;
const doq_stream = dns_client.doq_stream;
const doq_stream_flow = dns_client.doq_stream_flow;
const doq_stream_state = dns_client.doq_stream_state;

const ObjectStorage = dns_client.request_objects.Storage;

const H1Pool = struct {
    allocator: std.mem.Allocator,
    active_request: ?*doh1_request_context.RequestContext = null,
    pending_requests: @import("wizdns").runtime.intrusive_list.List(doh1_request_context.RequestContext, "pending_link") = .{},
    ready_requests: @import("wizdns").internals.outbound.dns_client.ready_queue.Queue(doh1_request_context.RequestContext) = .{},
    objects: *ObjectStorage,
    config: struct { address: []const u8, port: u16 } = .{ .address = "unit", .port = 443 },

    fn deinit(self: *@This()) void {
        doh1_request_pool.discardOutstanding(self);
        self.objects.destroy();
    }
};

test "outbound.dns_client.doh1: request pool fails active and pending into ready queue" {
    var pool = H1Pool{ .allocator = std.testing.allocator, .objects = try ObjectStorage.create(std.testing.allocator, 8) };
    defer pool.deinit();

    const active = try doh1_request_pool.acquire(&pool);
    active.token = 11;
    pool.active_request = active;

    const pending = try doh1_request_pool.acquire(&pool);
    pending.token = 12;
    pool.pending_requests.push(pending);

    var failing = std.testing.FailingAllocator.init(std.testing.allocator, .{ .fail_index = 0, .resize_fail_index = 0 });
    pool.allocator = failing.allocator();
    doh1_request_pool.failActiveAndPending(&pool, error.ConnectionClosed);
    pool.allocator = std.testing.allocator;
    try std.testing.expect(pool.active_request == null);
    try std.testing.expectEqual(@as(usize, 0), pool.pending_requests.len);
    try std.testing.expectEqual(@as(usize, 2), pool.ready_requests.len);
    try std.testing.expect(!failing.has_induced_failure);
    try std.testing.expectEqual(error.ConnectionClosed, active.failed.?);
    try std.testing.expectEqual(error.ConnectionClosed, pending.failed.?);
}

test "outbound.dns_client.doh1: request pool reuses cleared request context" {
    var pool = H1Pool{ .allocator = std.testing.allocator, .objects = try ObjectStorage.create(std.testing.allocator, 8) };
    defer pool.deinit();

    const first = try doh1_request_pool.acquire(&pool);
    try first.prepare(
        pool.allocator,
        &[_]u8{ 0x12, 0x34 },
        0x1234,
        "POST /dns-query HTTP/1.1\r\nHost: dns.example\r\nAccept: application/dns-message\r\nContent-Type: application/dns-message\r\nContent-Length: ",
    );
    first.token = 42;
    first.status_code = 503;
    doh1_request_pool.release(&pool, first);

    const reused = try doh1_request_pool.acquire(&pool);
    try std.testing.expect(reused == first);
    try std.testing.expectEqual(@as(usize, 0), reused.request_data.items.len);
    try std.testing.expectEqual(@as(u16, 0), reused.status_code);
    doh1_request_pool.release(&pool, reused);
}

test "outbound.dns_client.doh1: http response head selects body mode and materializes dns body" {
    const allocator = std.testing.allocator;
    var req = doh1_request_context.RequestContext{};
    defer req.deinit(allocator);

    const response =
        "HTTP/1.1 200 OK\r\n" ++
        "Content-Type: application/dns-message\r\n" ++
        "Content-Length: 4\r\n" ++
        "\r\n" ++
        "\xde\xad\xbe\xef";
    try req.response_data.appendSlice(allocator, response);
    req.header_len = std.mem.find(u8, req.response_data.items, "\r\n\r\n").? + 4;

    try doh1_http.parseResponseHead(&req);
    try std.testing.expectEqual(@as(u16, 200), req.status_code);
    try std.testing.expectEqual(doh1_http.ResponseBodyMode.content_length, req.body_mode);
    try std.testing.expectEqual(@as(usize, 4), req.body_len);
    try std.testing.expect(!req.connection_close);

    const body = try doh1_http.materializeDnsBody(allocator, &req);
    defer allocator.free(body);
    try std.testing.expectEqualSlices(u8, "\xde\xad\xbe\xef", body);
}

test "outbound.dns_client.doh1: content length larger than dns message is rejected" {
    const allocator = std.testing.allocator;
    var req = doh1_request_context.RequestContext{};
    defer req.deinit(allocator);

    const response =
        "HTTP/1.1 200 OK\r\n" ++
        "Content-Type: application/dns-message\r\n" ++
        "Content-Length: 65536\r\n" ++
        "\r\n";
    try req.response_data.appendSlice(allocator, response);
    req.header_len = std.mem.find(u8, req.response_data.items, "\r\n\r\n").? + 4;

    try std.testing.expectError(error.PayloadTooLarge, doh1_http.parseResponseHead(&req));
}

test "outbound.dns_client.doh1: chunked and close-delimited bodies materialize correctly" {
    const allocator = std.testing.allocator;

    var chunked = doh1_request_context.RequestContext{};
    defer chunked.deinit(allocator);
    const chunked_response =
        "HTTP/1.1 200 OK\r\n" ++
        "Transfer-Encoding: chunked\r\n" ++
        "\r\n" ++
        "2\r\nab\r\n2\r\ncd\r\n0\r\n\r\n";
    try chunked.response_data.appendSlice(allocator, chunked_response);
    chunked.header_len = std.mem.find(u8, chunked.response_data.items, "\r\n\r\n").? + 4;
    try doh1_http.parseResponseHead(&chunked);
    chunked.body_len = (try http1_wire.findChunkedMessageEnd(chunked.response_data.items[chunked.header_len..])).?;
    const decoded = try doh1_http.materializeDnsBody(allocator, &chunked);
    defer allocator.free(decoded);
    try std.testing.expectEqualSlices(u8, "abcd", decoded);

    var close_delimited = doh1_request_context.RequestContext{};
    defer close_delimited.deinit(allocator);
    const close_response =
        "HTTP/1.1 200 OK\r\n" ++
        "Connection: close\r\n" ++
        "\r\n" ++
        "\x01\x02";
    try close_delimited.response_data.appendSlice(allocator, close_response);
    close_delimited.header_len = std.mem.find(u8, close_delimited.response_data.items, "\r\n\r\n").? + 4;
    try doh1_http.parseResponseHead(&close_delimited);
    try std.testing.expectEqual(doh1_http.ResponseBodyMode.close_delimited, close_delimited.body_mode);
    try std.testing.expect(close_delimited.connection_close);
    const close_body = try doh1_http.materializeDnsBody(allocator, &close_delimited);
    defer allocator.free(close_body);
    try std.testing.expectEqualSlices(u8, "\x01\x02", close_body);
}

test "outbound.dns_client.doh1: rejects bytes beyond the response framing boundary" {
    const allocator = std.testing.allocator;

    var content_length = doh1_request_context.RequestContext{};
    defer content_length.deinit(allocator);
    content_length.body_mode = .content_length;
    content_length.body_len = 2;
    try std.testing.expectError(error.InvalidResponse, doh1_http.advanceResponseBody(&content_length, "dns-extra"));

    var chunked = doh1_request_context.RequestContext{};
    defer chunked.deinit(allocator);
    chunked.body_mode = .chunked;
    try std.testing.expectError(error.InvalidResponse, doh1_http.advanceResponseBody(&chunked, "2\r\ndn\r\n0\r\n\r\nextra"));

    var no_body = doh1_request_context.RequestContext{};
    defer no_body.deinit(allocator);
    no_body.body_mode = .none;
    try std.testing.expectError(error.InvalidResponse, doh1_http.advanceResponseBody(&no_body, "unexpected"));
}

test "outbound.dns_client.doh2: stream context accepts owned request buffer" {
    const allocator = std.testing.allocator;
    var ctx: doh2_stream.StreamContext = .{};
    defer ctx.deinit(allocator);

    const owned = try allocator.dupe(u8, &[_]u8{ 0x12, 0x34, 0x01, 0x00 });
    ctx.prepareOwned(allocator, owned, 900, 0x1234, 1024);
    try std.testing.expectEqual(owned.ptr, ctx.request_data.ptr);
    try std.testing.expectEqual(@as(?u64, 900), ctx.deadline_ns);

    doh2_stream.shrinkRequestBuffer(&ctx, allocator, 8);
    try std.testing.expectEqual(@as(usize, 4), ctx.request_data.len);

    try ctx.prepare(allocator, "oversized", 901, 0x1234, 1024);
    doh2_stream.shrinkRequestBuffer(&ctx, allocator, 8);
    try std.testing.expectEqual(@as(usize, 0), ctx.request_data.len);
}

test "outbound.dns_client.doh2: failed request resize preserves owned buffer" {
    const allocator = std.testing.allocator;
    var ctx = doh2_stream.StreamContext{};
    defer ctx.deinit(allocator);

    try ctx.prepare(allocator, "old", 900, 0x1234, 1024);
    const old_ptr = ctx.request_data.ptr;
    var failing = std.testing.FailingAllocator.init(allocator, .{ .fail_index = 0, .resize_fail_index = 0 });
    try std.testing.expectError(error.OutOfMemory, ctx.prepare(failing.allocator(), "larger query", 900, 0x1234, 1024));

    try std.testing.expectEqual(old_ptr, ctx.request_data.ptr);
    try std.testing.expectEqualStrings("old", ctx.request_data);
}

const H2StateCtx = struct {
    pub const StreamContext = doh2_stream.StreamContext;
    pub const AsyncPollResult = union(enum) {
        pending,
        ready: []u8,
        failed: anyerror,
    };
    pub const ReadyResult = struct {
        token: usize,
        result: AsyncPollResult,
    };
    pub const pooled_request_buffer_retain_limit_bytes = 8;
    pub const pooled_response_buffer_retain_limit_bytes = 8;
};

const H2State = doh2_stream_state.Handler(H2StateCtx);
const H2Callbacks = doh2_callbacks.Handler(H2Client, doh2_stream.StreamContext);
const H2Flow = doh2_stream_flow.Handler(struct {
    pub const Callbacks = H2Callbacks;

    pub fn outgoingStreamCapacity(client: *H2Client) usize {
        return client.outgoing_stream_capacity;
    }

    pub fn markStreamReady(client: *H2Client, ctx: *doh2_stream.StreamContext) void {
        H2State.markReady(client, ctx);
    }
});

const H2Client = struct {
    authority: []const u8 = "unit",
    schedule: dns_client.stream_schedule.Schedule(doh2_stream.StreamContext) = .{},
    allocator: std.mem.Allocator,
    callback_error: ?anyerror = null,
    session: ?*nghttp2.nghttp2_session = null,
    pending_streams: @import("wizdns").runtime.intrusive_list.List(doh2_stream.StreamContext, "pending_link") = .{},
    active_streams: @import("wizdns").runtime.intrusive_list.List(doh2_stream.StreamContext, "active_link") = .{},
    ready_streams: @import("wizdns").internals.outbound.dns_client.ready_queue.Queue(doh2_stream.StreamContext) = .{},
    objects: *ObjectStorage,
    leased_streams: usize = 0,
    next_stream_deadline_ns: ?u64 = null,
    next_stream_deadline_dirty: bool = false,
    peer_settings_received: bool = false,
    outgoing_stream_capacity: usize = std.math.maxInt(usize),
    path: []const u8 = "/dns-query",
    config: struct { address: []const u8, port: u16 } = .{ .address = "unit", .port = 443 },

    pub fn findActiveStreamById(self: *@This(), stream_id: i32) ?*doh2_stream.StreamContext {
        return self.objects.getObject(.doh2, self, stream_id);
    }

    pub fn markStreamReady(self: *@This(), ctx: *doh2_stream.StreamContext) void {
        H2State.markReady(self, ctx);
    }

    pub fn notePeerSettingsReceived(self: *@This()) void {
        self.peer_settings_received = true;
    }
    pub fn noteStreamChanged(self: *@This(), ctx: *doh2_stream.StreamContext) void {
        if (ctx.active) self.schedule.mark(ctx);
    }
    pub fn releaseRetainedStream(self: *@This(), ctx: *doh2_stream.StreamContext) void {
        H2State.release(self, ctx);
    }
};

test "outbound.dns_client.doh2: ready response uses caller allocator" {
    var storage: [4096]u8 = undefined;
    var fixed = std.heap.FixedBufferAllocator.init(&storage);
    var client = H2Client{ .allocator = fixed.allocator(), .objects = try ObjectStorage.create(fixed.allocator(), 8) };
    defer client.objects.destroy();
    defer {
        unbindStreams(&client);
    }

    const ctx = try H2State.acquire(&client);
    try ctx.response_data.appendSlice(client.allocator, &[_]u8{ 0xaa, 0xbb });
    ctx.original_dns_id = 0x1234;
    ctx.http_status = 200;
    ctx.response_complete = true;
    ctx.reaped = true;

    const result = try H2State.pollResult(&client, ctx, std.testing.allocator);
    const body = result.ready;
    defer std.testing.allocator.free(body);
    try std.testing.expectEqualSlices(u8, &[_]u8{ 0x12, 0x34 }, body);
}

test "outbound.dns_client.doh2: stream state ignores canceled deadlines and marks ready once" {
    var client = H2Client{ .allocator = std.testing.allocator, .objects = try ObjectStorage.create(std.testing.allocator, 8) };
    defer client.objects.destroy();
    defer {}

    var pending = doh2_stream.StreamContext{ .deadline_ns = 300 };
    var canceled = doh2_stream.StreamContext{ .deadline_ns = 100, .canceled = true };
    var active = doh2_stream.StreamContext{ .deadline_ns = 200 };
    client.pending_streams.push(&pending);
    client.pending_streams.push(&canceled);
    (&active).active = true;
    client.schedule.mark(&active);
    client.active_streams.push(&active);

    client.schedule.add(&pending);
    client.schedule.add(&active);
    defer client.schedule.clear();
    try std.testing.expectEqual(@as(?u64, 200), client.schedule.nextDeadline());

    H2State.markReady(&client, &active);
    H2State.markReady(&client, &active);
    try std.testing.expectEqual(@as(usize, 1), client.ready_streams.len);
    try std.testing.expectEqual(@as(usize, 1), client.ready_streams.len);
}

test "outbound.dns_client.doh2: callback data source streams request body and eof" {
    const allocator = std.testing.allocator;
    var client = H2Client{ .allocator = allocator, .objects = try ObjectStorage.create(allocator, 8) };
    defer client.objects.destroy();
    defer unbindStreams(&client);
    var ctx = doh2_stream.StreamContext{
        .stream_id = 1,
        .request_data = try allocator.dupe(u8, "abcdef"),
    };
    defer ctx.deinit(allocator);
    client.objects.bindObject(&client, 1, &ctx);
    defer client.objects.unbindObject(&client, 1);

    var source = [_]nghttp2.nghttp2_data_source{.{ .ptr = null }};
    var buf: [4]u8 = undefined;
    var flags = [_]u32{0};

    const first = H2Callbacks.dataSourceReadCallback(null, 1, &buf, buf.len, &flags, &source, &client);
    try std.testing.expectEqual(@as(isize, 4), @as(isize, first));
    try std.testing.expectEqualSlices(u8, "abcd", buf[0..4]);
    try std.testing.expectEqual(@as(usize, 4), ctx.request_offset);
    try std.testing.expectEqual(@as(u32, 0), flags[0]);

    flags[0] = 0;
    const second = H2Callbacks.dataSourceReadCallback(null, 1, &buf, buf.len, &flags, &source, &client);
    try std.testing.expectEqual(@as(isize, 2), @as(isize, second));
    try std.testing.expectEqualSlices(u8, "ef", buf[0..2]);
    try std.testing.expectEqual(nghttp2.NGHTTP2_DATA_FLAG_EOF, flags[0]);

    flags[0] = 0;
    const eof = H2Callbacks.dataSourceReadCallback(null, 1, &buf, buf.len, &flags, &source, &client);
    try std.testing.expectEqual(@as(isize, 0), @as(isize, eof));
    try std.testing.expectEqual(nghttp2.NGHTTP2_DATA_FLAG_EOF, flags[0]);
}

test "outbound.dns_client.doh2: callback data source handles missing context as eof" {
    var source = [_]nghttp2.nghttp2_data_source{.{ .ptr = null }};
    var buf: [4]u8 = undefined;
    var flags = [_]u32{0};

    const n = H2Callbacks.dataSourceReadCallback(null, 1, &buf, buf.len, &flags, &source, null);
    try std.testing.expectEqual(@as(isize, 0), @as(isize, n));
    try std.testing.expectEqual(nghttp2.NGHTTP2_DATA_FLAG_EOF, flags[0]);
}

test "outbound.dns_client.doh2: response data is capped to dns message size" {
    const allocator = std.testing.allocator;
    var client = H2Client{ .allocator = allocator, .objects = try ObjectStorage.create(allocator, 8) };
    defer client.objects.destroy();
    defer {}

    var ctx = doh2_stream.StreamContext{};
    defer ctx.response_data.deinit(allocator);

    const max_dns_payload = std.math.maxInt(u16);
    const payload = try allocator.alloc(u8, max_dns_payload);
    defer allocator.free(payload);
    @memset(payload, 'x');

    try H2Callbacks.appendResponseData(&client, &ctx, payload);
    try std.testing.expectEqual(max_dns_payload, ctx.response_data.items.len);
    try std.testing.expectError(error.PayloadTooLarge, H2Callbacks.appendResponseData(&client, &ctx, "x"));
    try std.testing.expectEqual(max_dns_payload, ctx.response_data.items.len);
}

test "outbound.dns_client.doh2: final non-200 status is fail-fast" {
    try std.testing.expect(!H2Callbacks.isFinalHttpErrorStatus(100));
    try std.testing.expect(!H2Callbacks.isFinalHttpErrorStatus(200));
    try std.testing.expect(H2Callbacks.isFinalHttpErrorStatus(204));
    try std.testing.expect(H2Callbacks.isFinalHttpErrorStatus(429));
    try std.testing.expect(H2Callbacks.isFinalHttpErrorStatus(503));
}

test "outbound.dns_client.doh2: peer capacity becomes known after initial settings" {
    var client = H2Client{ .allocator = std.testing.allocator, .objects = try ObjectStorage.create(std.testing.allocator, 8) };
    defer client.objects.destroy();
    var settings_frame = nghttp2.nghttp2_frame_hd{
        .length = 0,
        .stream_id = 0,
        .type = nghttp2.NGHTTP2_SETTINGS,
        .flags = nghttp2.NGHTTP2_FLAG_ACK,
        .reserved = 0,
    };

    try std.testing.expectEqual(@as(c_int, 0), H2Callbacks.onFrameRecvCallback(null, &settings_frame, &client));
    try std.testing.expect(!client.peer_settings_received);

    settings_frame.flags = nghttp2.NGHTTP2_FLAG_NONE;
    try std.testing.expectEqual(@as(c_int, 0), H2Callbacks.onFrameRecvCallback(null, &settings_frame, &client));
    try std.testing.expect(client.peer_settings_received);
}

test "outbound.dns_client.doh2: flow cancels active stream into ready queue" {
    var client = H2Client{ .allocator = std.testing.allocator, .objects = try ObjectStorage.create(std.testing.allocator, 8) };
    defer client.objects.destroy();
    defer {}

    var ctx = doh2_stream.StreamContext{
        .stream_id = 7,
        .canceled = true,
        .deadline_ns = 600,
    };
    (&ctx).active = true;
    client.schedule.mark(&ctx);
    client.active_streams.push(&ctx);

    try std.testing.expect(try H2Flow.cancelCanceledStreams(&client));
    H2State.reapFinished(&client);
    try std.testing.expectEqual(@as(usize, 0), client.active_streams.len);
    try std.testing.expectEqual(@as(usize, 1), client.ready_streams.len);
    try std.testing.expectEqual(@as(usize, 1), client.ready_streams.len);
    try std.testing.expectEqual(error.Timeout, ctx.failed.?);
    try std.testing.expect(client.schedule.nextDeadline() == null);
}

test "outbound.dns_client.doh2: flow keeps pending streams above peer capacity" {
    var client = H2Client{
        .objects = try ObjectStorage.create(std.testing.allocator, 8),
        .allocator = std.testing.allocator,
        .session = @ptrFromInt(0x1000),
        .outgoing_stream_capacity = 0,
    };
    defer client.objects.destroy();
    defer {}

    var ctx = doh2_stream.StreamContext{};
    client.pending_streams.push(&ctx);

    try H2Flow.submitPendingStreams(&client);
    try std.testing.expectEqual(@as(usize, 1), client.pending_streams.len);
    try std.testing.expectEqual(@as(usize, 0), client.active_streams.len);
    try std.testing.expect(!doh2_stream_flow.pendingNeedsWritable(1, 1, 1));
    try std.testing.expect(doh2_stream_flow.pendingNeedsWritable(1, 0, 1));
}

test "outbound.dns_client.doh3: stream reset retains small owned request buffer" {
    const allocator = std.testing.allocator;
    var ctx = try doh3_stream.StreamContext.init(allocator, "dns.example", "/dns-query");
    defer ctx.deinit();

    const owned = try allocator.dupe(u8, &[_]u8{ 0xaa, 0xbb, 0x01, 0x00 });
    try ctx.prepareOwned("dns.example", "/dns-query", owned, 0xaabb, 1200);
    try ctx.response_data.appendSlice(allocator, &[_]u8{ 1, 2, 3 });
    ctx.token = 77;
    ctx.stream_id = 9;
    ctx.http_status = 503;
    ctx.response_complete = true;
    ctx.failed = error.HttpError;
    ctx.canceled = true;
    ctx.reaped = true;
    ctx.write_pending = true;

    ctx.resetForPool();
    try std.testing.expectEqual(@as(usize, 4), ctx.request_data.len);
    try std.testing.expectEqual(@as(usize, 0), ctx.response_data.items.len);
    try std.testing.expectEqual(@as(i64, -1), ctx.stream_id);
    try std.testing.expect(ctx.failed == null);
    try std.testing.expect(!ctx.write_pending);
    try std.testing.expect(ctx.deadline_ns == null);
}

test "outbound.dns_client.doh3: response lifecycle maps status and stream close failures" {
    const allocator = std.testing.allocator;
    var ctx = try doh3_stream.StreamContext.init(allocator, "dns.example", "/dns-query");
    defer ctx.deinit();

    doh3_response.applyHeader(&ctx, ":status", "503");
    doh3_response.endStream(&ctx);
    try std.testing.expectEqual(error.HttpError, ctx.failed.?);

    ctx.resetForPool();
    doh3_response.endStream(&ctx);
    try std.testing.expectEqual(error.HttpError, ctx.failed.?);

    ctx.resetForPool();
    doh3_response.applyHeader(&ctx, ":status", "invalid");
    doh3_response.endStream(&ctx);
    try std.testing.expectEqual(error.HttpError, ctx.failed.?);

    ctx.resetForPool();
    const data = [_]u8{ 0xde, 0xad, 0xbe, 0xef };
    try doh3_response.appendData(&ctx, &data, data.len);
    doh3_response.applyHeader(&ctx, ":status", "200");
    doh3_response.endStream(&ctx);
    try std.testing.expect(ctx.response_complete);
    try std.testing.expectEqualSlices(u8, &data, ctx.response_data.items);

    ctx.resetForPool();
    doh3_response.failOnStreamClosed(&ctx);
    try std.testing.expectEqual(error.ConnectionClosed, ctx.failed.?);
}

test "outbound.dns_client.doh3: response data is capped to dns message size" {
    const allocator = std.testing.allocator;
    var ctx = try doh3_stream.StreamContext.init(allocator, "dns.example", "/dns-query");
    defer ctx.deinit();

    const max_dns_payload = std.math.maxInt(u16);
    const payload = try allocator.alloc(u8, max_dns_payload);
    defer allocator.free(payload);
    @memset(payload, 'x');

    try doh3_response.appendData(&ctx, payload.ptr, payload.len);
    try std.testing.expectEqual(max_dns_payload, ctx.response_data.items.len);
    try std.testing.expectError(error.PayloadTooLarge, doh3_response.appendData(&ctx, "x", 1));
    try std.testing.expectEqual(max_dns_payload, ctx.response_data.items.len);
}

test "outbound.dns_client.doh3: request headers and reader preserve metadata body and eof" {
    const allocator = std.testing.allocator;
    var ctx = try doh3_stream.StreamContext.init(allocator, "request.example:8443", "/custom-dns?source=test");
    defer ctx.deinit();

    try ctx.prepare("request.example:8443", "/custom-dns?source=test", &[_]u8{ 1, 2, 3 }, 0x0102, 900);
    try std.testing.expectEqualStrings("3", ctx.request_ctx.contentLength());

    var headers = @as([7]nghttp3.Nv, @splat(std.mem.zeroes(nghttp3.Nv)));
    doh3_request.makeRequestHeaders(&ctx, &headers);
    const expected_headers = [_]struct { name: []const u8, value: []const u8 }{
        .{ .name = ":method", .value = "POST" },
        .{ .name = ":scheme", .value = "https" },
        .{ .name = ":authority", .value = "request.example:8443" },
        .{ .name = ":path", .value = "/custom-dns?source=test" },
        .{ .name = "content-type", .value = "application/dns-message" },
        .{ .name = "content-length", .value = "3" },
        .{ .name = "accept", .value = "application/dns-message" },
    };
    for (headers, expected_headers) |header, expected| {
        try std.testing.expectEqualStrings(expected.name, header.name[0..header.namelen]);
        try std.testing.expectEqualStrings(expected.value, header.value[0..header.valuelen]);
        try std.testing.expectEqual(nghttp3.NV_FLAG_NO_COPY_NAME | nghttp3.NV_FLAG_NO_COPY_VALUE | nghttp3.NV_FLAG_NEVER_INDEX, header.flags);
    }

    var vec: [1]nghttp3.Vec = undefined;
    var flags: u32 = 0;
    const nread = doh3_request.dataSourceReadCallback(null, 1, &vec, 1, &flags, null, &ctx);
    try std.testing.expectEqual(@as(isize, 1), @as(isize, nread));
    try std.testing.expectEqual(@as(usize, 3), vec[0].len);
    try std.testing.expectEqualSlices(u8, &.{ 1, 2, 3 }, vec[0].base[0..vec[0].len]);
    try std.testing.expectEqual(nghttp3.DATA_FLAG_EOF, flags);
    try std.testing.expectEqual(@as(usize, 3), ctx.request_committed_offset);

    flags = 0;
    const eof = doh3_request.dataSourceReadCallback(null, 1, &vec, 1, &flags, null, &ctx);
    try std.testing.expectEqual(@as(isize, 0), @as(isize, eof));
    try std.testing.expectEqual(nghttp3.DATA_FLAG_EOF, flags);
}

test "outbound.dns_client.doh3: failed request resize preserves owned buffer" {
    const allocator = std.testing.allocator;
    var ctx = try doh3_stream.StreamContext.init(allocator, "dns.example", "/dns-query");
    defer ctx.deinit();

    try ctx.prepare("dns.example", "/dns-query", "old", 0x6f6c, 900);
    const old_ptr = ctx.request_data.ptr;
    var failing = std.testing.FailingAllocator.init(allocator, .{ .fail_index = 0, .resize_fail_index = 0 });
    ctx.allocator = failing.allocator();
    try std.testing.expectError(error.OutOfMemory, ctx.prepare("dns.example", "/dns-query", "larger query", 0x6c61, 900));
    ctx.allocator = allocator;

    try std.testing.expectEqual(old_ptr, ctx.request_data.ptr);
    try std.testing.expectEqualStrings("old", ctx.request_data);
}

test "outbound.dns_client.doh3: request storage remains until body acknowledgement" {
    const allocator = std.testing.allocator;
    var ctx = try doh3_stream.StreamContext.init(allocator, "dns.example", "/dns-query");
    defer ctx.deinit();

    try ctx.prepare("dns.example", "/dns-query", "query", 0x7175, 900);
    try std.testing.expect(!ctx.requestStorageCanBeReleased());
    try std.testing.expect(ctx.acknowledgeRequest(2));
    try std.testing.expect(!ctx.requestStorageCanBeReleased());
    try std.testing.expect(ctx.acknowledgeRequest(3));
    try std.testing.expect(ctx.requestStorageCanBeReleased());
    try std.testing.expect(!ctx.acknowledgeRequest(1));
}

const H3StateCtx = struct {
    pub const StreamContext = doh3_stream.StreamContext;
    pub const AsyncPollResult = union(enum) {
        pending,
        ready: []u8,
        failed: anyerror,
    };
    pub const ReadyResult = struct {
        token: usize,
        result: AsyncPollResult,
    };
};

const H3State = doh3_stream_state.Handler(H3StateCtx);
const H3FakeConn = struct {
    callback_error: ?anyerror = null,
    ngtcp2_conn: ?*ngtcp2.Connection = null,
    nghttp3_conn: ?*nghttp3.Connection = null,
};
const H3Flow = doh3_stream_flow.Handler(struct {
    pub fn markStreamReady(client: anytype, ctx: *doh3_stream.StreamContext) void {
        H3State.markReady(client, ctx);
    }

    pub fn markStreamWritePending(client: anytype, ctx: *doh3_stream.StreamContext) void {
        H3State.markWritePending(client, ctx);
    }

    pub fn clearStreamWritePending(client: anytype, ctx: *doh3_stream.StreamContext) void {
        H3State.clearWritePending(client, ctx);
    }

    pub fn detachStreamUserData(client: anytype, stream_id: i64) void {
        _ = client;
        _ = stream_id;
    }
});

const H3Client = struct {
    schedule: dns_client.stream_schedule.Schedule(doh3_stream.StreamContext) = .{},
    allocator: std.mem.Allocator = std.testing.allocator,
    conn: ?*H3FakeConn = null,
    active_streams: @import("wizdns").runtime.intrusive_list.List(doh3_stream.StreamContext, "active_link") = .{},
    ready_streams: @import("wizdns").internals.outbound.dns_client.ready_queue.Queue(doh3_stream.StreamContext) = .{},
    objects: *ObjectStorage,
    leased_streams: usize = 0,
    active_writable_streams: usize = 0,
    next_stream_deadline_dirty: bool = false,
    path: []const u8 = "/dns-query",
    config: struct { address: []const u8, port: u16 } = .{ .address = "unit", .port = 443 },

    authority: []const u8 = "dns.example",

    pub fn noteStreamChanged(self: *@This(), ctx: *doh3_stream.StreamContext) void {
        if (ctx.active) self.schedule.mark(ctx);
    }
    pub fn releaseRetainedStream(self: *@This(), ctx: *doh3_stream.StreamContext) void {
        H3State.release(self, ctx);
    }
    fn deinitLists(self: *@This()) void {
        self.schedule.clear();

        unbindStreams(self);
    }
};

fn acquireAndReleaseH3Stream(allocator: std.mem.Allocator) !void {
    var client = H3Client{ .allocator = allocator, .objects = try ObjectStorage.create(allocator, 8) };
    defer client.objects.destroy();
    defer client.deinitLists();
    const ctx = try H3State.acquire(&client);
    H3State.release(&client, ctx);
}

test "outbound.dns_client.doh3: ready response uses caller allocator" {
    var storage: [8192]u8 = undefined;
    var fixed = std.heap.FixedBufferAllocator.init(&storage);
    var client = H3Client{ .allocator = fixed.allocator(), .objects = try ObjectStorage.create(fixed.allocator(), 8) };
    defer client.objects.destroy();
    defer client.deinitLists();

    const ctx = try H3State.acquire(&client);
    ctx.original_dns_id = 0x1234;
    try ctx.response_data.appendSlice(client.allocator, &[_]u8{ 0x12, 0x34 });
    ctx.http_status = 200;
    ctx.response_complete = true;
    ctx.reaped = true;

    const result = try H3State.pollResult(&client, ctx, std.testing.allocator);
    const body = result.ready;
    defer std.testing.allocator.free(body);
    try std.testing.expectEqualSlices(u8, &[_]u8{ 0x12, 0x34 }, body);
}

test "outbound.dns_client.doh3: stream acquire releases partial initialization" {
    try std.testing.checkAllAllocationFailures(std.testing.allocator, acquireAndReleaseH3Stream, .{});
}

test "outbound.dns_client.doh3: write-pending counter is idempotent" {
    const allocator = std.testing.allocator;
    var client = H3Client{ .objects = try ObjectStorage.create(std.testing.allocator, 8) };
    defer client.objects.destroy();
    var ctx = try doh3_stream.StreamContext.init(allocator, "dns.example", "/dns-query");
    defer ctx.deinit();

    H3State.markWritePending(&client, &ctx);
    H3State.markWritePending(&client, &ctx);
    try std.testing.expect(ctx.write_pending);
    try std.testing.expectEqual(@as(usize, 1), client.active_writable_streams);
    try std.testing.expectEqual(@as(usize, 1), client.active_writable_streams);

    H3State.clearWritePending(&client, &ctx);
    H3State.clearWritePending(&client, &ctx);
    try std.testing.expect(!ctx.write_pending);
    try std.testing.expectEqual(@as(usize, 0), client.active_writable_streams);
    try std.testing.expectEqual(@as(usize, 0), client.active_writable_streams);
}

test "outbound.dns_client.doh3: canceling one stream preserves its sibling" {
    const allocator = std.testing.allocator;
    var client = H3Client{ .objects = try ObjectStorage.create(std.testing.allocator, 8) };
    defer client.objects.destroy();
    defer client.deinitLists();
    var canceled = try doh3_stream.StreamContext.init(allocator, "dns.example", "/dns-query");
    defer canceled.deinit();
    var survivor = try doh3_stream.StreamContext.init(allocator, "dns.example", "/dns-query");
    defer survivor.deinit();

    canceled.stream_id = 7;
    canceled.canceled = true;
    survivor.stream_id = 9;
    (&canceled).active = true;
    client.schedule.mark(&canceled);
    client.active_streams.push(&canceled);
    (&survivor).active = true;
    client.schedule.mark(&survivor);
    client.active_streams.push(&survivor);

    try std.testing.expect(try H3Flow.processChangedStreams(&client));
    try std.testing.expectEqual(@as(usize, 1), client.active_streams.len);
    try std.testing.expectEqual(&survivor, client.active_streams.head.?);
    try std.testing.expectEqual(@as(usize, 1), client.ready_streams.len);
    try std.testing.expectEqual(error.Timeout, canceled.failed.?);
    try std.testing.expect(survivor.failed == null);
}

test "outbound.dns_client.doh3: flow reaps http error stream into ready queue" {
    const allocator = std.testing.allocator;
    var client = H3Client{ .allocator = allocator, .objects = try ObjectStorage.create(allocator, 8) };
    defer client.objects.destroy();
    defer client.deinitLists();
    var ctx = try doh3_stream.StreamContext.init(allocator, "dns.example", "/dns-query");
    defer ctx.deinit();

    try ctx.prepare("dns.example", "/dns-query", "query", 0x7175, 900);
    ctx.stream_id = 33;
    doh3_response.applyHeader(&ctx, ":status", "503");
    try std.testing.expect(!ctx.response_complete);
    ctx.write_pending = true;
    (&ctx).active = true;
    client.schedule.mark(&ctx);
    client.active_streams.push(&ctx);
    client.objects.bindObject(&client, ctx.stream_id, &ctx);
    client.active_writable_streams = 1;

    _ = try H3Flow.processChangedStreams(&client);
    try std.testing.expectEqual(@as(usize, 0), client.active_streams.len);
    try std.testing.expectEqual(@as(usize, 0), client.objects.index.count());
    try std.testing.expectEqual(@as(usize, 1), client.ready_streams.len);
    try std.testing.expectEqual(error.HttpError, ctx.failed.?);
    try std.testing.expect(!ctx.write_pending);
    try std.testing.expect(client.schedule.nextDeadline() == null);
}

test "outbound.dns_client.doh3: completed response is ready before ACK while request storage remains retained" {
    const allocator = std.testing.allocator;
    var client = H3Client{ .allocator = allocator, .objects = try ObjectStorage.create(allocator, 8) };
    defer client.objects.destroy();
    defer client.deinitLists();
    var ctx = try doh3_stream.StreamContext.init(allocator, "dns.example", "/dns-query");
    defer ctx.deinit();

    try ctx.prepare("dns.example", "/dns-query", "query", 0x7175, 900);
    ctx.stream_id = 35;
    ctx.http_status = 200;
    ctx.response_complete = true;
    (&ctx).active = true;
    client.schedule.mark(&ctx);
    client.active_streams.push(&ctx);
    client.objects.bindObject(&client, ctx.stream_id, &ctx);

    _ = try H3Flow.processChangedStreams(&client);
    try std.testing.expectEqual(@as(usize, 1), client.active_streams.len);
    try std.testing.expectEqual(@as(usize, 1), client.ready_streams.len);
    try std.testing.expectEqual(&ctx, client.objects.getObject(.doh3, &client, ctx.stream_id).?);

    try std.testing.expect(ctx.acknowledgeRequest(ctx.request_data.len));
    client.schedule.mark(&ctx);
    _ = try H3Flow.processChangedStreams(&client);
    try std.testing.expectEqual(@as(usize, 0), client.active_streams.len);
    try std.testing.expectEqual(@as(usize, 1), client.ready_streams.len);
    try std.testing.expect(client.objects.getObject(.doh3, &client, ctx.stream_id) == null);
}

test "outbound.dns_client.doh3: response buffer at retention limit stays pooled" {
    const allocator = std.testing.allocator;
    var ctx = try doh3_stream.StreamContext.init(allocator, "dns.example", "/dns-query");
    defer ctx.deinit();

    ctx.response_data.clearAndFree(allocator);
    try ctx.response_data.ensureTotalCapacityPrecise(allocator, reuse_limits.RESPONSE_BUFFER_RETAIN_BYTES);
    try std.testing.expectEqual(reuse_limits.RESPONSE_BUFFER_RETAIN_BYTES, ctx.response_data.capacity);
    ctx.request_data = try allocator.alloc(u8, reuse_limits.REQUEST_BUFFER_RETAIN_BYTES + 1);

    ctx.resetForPool();
    try std.testing.expectEqual(reuse_limits.RESPONSE_BUFFER_RETAIN_BYTES, ctx.response_data.capacity);
    try std.testing.expectEqual(@as(usize, 0), ctx.request_data.len);
}

test "outbound.dns_client.doq: stream prepare frames query and reuses the request buffer" {
    const allocator = std.testing.allocator;
    const ctx = try allocator.create(doq_stream.StreamContext);
    ctx.* = .{
        .allocator = allocator,
        .response_data = try std.ArrayList(u8).initCapacity(allocator, 8),
        .request_data = try allocator.alloc(u8, 2),
    };
    defer {
        ctx.deinit();
        allocator.destroy(ctx);
    }

    ctx.response_data.clearAndFree(allocator);
    try ctx.response_data.ensureTotalCapacityPrecise(allocator, 8);
    doq_stream.clearOrShrinkResponseBuffer(allocator, &ctx.response_data, 8);
    try std.testing.expectEqual(@as(usize, 8), ctx.response_data.capacity);

    try ctx.prepare(&[_]u8{ 0x12, 0x34, 0x01 }, 500);
    try std.testing.expectEqual(@as(usize, 5), ctx.request_data.len);
    try std.testing.expectEqual(@as(u16, 3), std.mem.readInt(u16, ctx.request_data[0..2], .big));
    try std.testing.expectEqualSlices(u8, &[_]u8{ 0x00, 0x00, 0x01 }, ctx.request_data[2..]);
    try std.testing.expectEqual(@as(u16, 0x1234), ctx.original_dns_id);

    const buffer = ctx.request_data.ptr;
    try ctx.prepare(&.{ 0xaa, 0xbb, 0x01 }, 600);
    try std.testing.expectEqual(buffer, ctx.request_data.ptr);
    try ctx.prepare(&.{ 0xaa, 0xbb }, 700);
    try std.testing.expectEqualSlices(u8, &[_]u8{ 0, 2, 0x00, 0x00 }, ctx.request_data);
    try std.testing.expectEqual(@as(u16, 0xaabb), ctx.original_dns_id);
    try std.testing.expectEqual(@as(?u64, 700), ctx.deadline_ns);
    try std.testing.expect(ctx.write_link.prev == null and ctx.write_link.next == null and ctx.send_next == null);

    doq_stream.shrinkRequestBuffer(allocator, ctx, 8);
    try std.testing.expectEqual(@as(usize, 4), ctx.request_data.len);

    try ctx.prepare("oversized", 701);
    doq_stream.shrinkRequestBuffer(allocator, ctx, 8);
    try std.testing.expectEqual(@as(usize, 0), ctx.request_data.len);
}

test "outbound.dns_client.doq: failed request resize preserves owned buffer" {
    const allocator = std.testing.allocator;
    const ctx = try allocator.create(doq_stream.StreamContext);
    ctx.* = .{
        .allocator = allocator,
        .response_data = try std.ArrayList(u8).initCapacity(allocator, 0),
        .request_data = try allocator.alloc(u8, 2),
    };
    defer {
        ctx.deinit();
        allocator.destroy(ctx);
    }

    try ctx.prepare("old", 500);
    const old_ptr = ctx.request_data.ptr;
    var failing = std.testing.FailingAllocator.init(allocator, .{ .fail_index = 0, .resize_fail_index = 0 });
    ctx.allocator = failing.allocator();
    try std.testing.expectError(error.OutOfMemory, ctx.prepare("larger query", 500));
    ctx.allocator = allocator;

    try std.testing.expectEqual(old_ptr, ctx.request_data.ptr);
    try std.testing.expectEqualSlices(u8, &[_]u8{ 0, 3, 0, 0, 'd' }, ctx.request_data);
    try std.testing.expectEqual(@as(u16, std.mem.readInt(u16, "ol", .big)), ctx.original_dns_id);
}

test "outbound.dns_client.doq: request storage remains borrowed until acknowledgement or close" {
    const allocator = std.testing.allocator;
    const ctx = try allocator.create(doq_stream.StreamContext);
    ctx.* = .{
        .allocator = allocator,
        .response_data = try std.ArrayList(u8).initCapacity(allocator, 0),
        .request_data = try allocator.alloc(u8, 2),
    };
    defer {
        ctx.deinit();
        allocator.destroy(ctx);
    }

    try ctx.prepare(&[_]u8{ 0x12, 0x34, 0x01 }, 500);
    try std.testing.expect(!ctx.requestStorageCanBeReleased());
    try std.testing.expect(ctx.acknowledgeRequest(2));
    try std.testing.expect(!ctx.requestStorageCanBeReleased());
    ctx.stream_closed = true;
    try std.testing.expect(ctx.requestStorageCanBeReleased());
}

test "outbound.dns_client.doq: response completes only at the exact framed FIN" {
    const allocator = std.testing.allocator;
    var complete = try initDoqStackStream(allocator);
    defer deinitDoqStackStream(&complete);
    try complete.receiveResponseData(&[_]u8{ 0x00, 0x02, 0xaa, 0xbb }, false);
    try std.testing.expect(!complete.response_complete);
    try complete.receiveResponseData(&.{}, true);
    try std.testing.expect(complete.response_complete);
    try std.testing.expectEqualSlices(u8, &[_]u8{ 0xaa, 0xbb }, complete.response_data.items);

    var truncated = try initDoqStackStream(allocator);
    defer deinitDoqStackStream(&truncated);
    try std.testing.expectError(error.InvalidDnsPacket, truncated.receiveResponseData(&[_]u8{ 0x00, 0x02, 0xaa }, true));

    var trailing = try initDoqStackStream(allocator);
    defer deinitDoqStackStream(&trailing);
    try std.testing.expectError(error.InvalidDnsPacket, trailing.receiveResponseData(&[_]u8{ 0x00, 0x02, 0xaa, 0xbb, 0xcc }, true));
}

test "outbound.dns_client.doq: close after exact bytes without FIN fails immediately" {
    const allocator = std.testing.allocator;
    var ctx = try initDoqStackStream(allocator);
    defer deinitDoqStackStream(&ctx);

    try ctx.receiveResponseData(&[_]u8{ 0x00, 0x02, 0xaa, 0xbb }, false);
    try std.testing.expect(!ctx.response_complete);
    ctx.noteStreamClosed();
    try std.testing.expectEqual(error.ConnectionClosed, ctx.failed.?);
    try std.testing.expect(ctx.requestStorageCanBeReleased());
}

const DoqStateCtx = struct {
    pub const StreamContext = doq_stream.StreamContext;
    pub const AsyncPollResult = union(enum) {
        pending,
        ready: []u8,
        failed: anyerror,
    };
    pub const ReadyResult = struct {
        token: usize,
        result: AsyncPollResult,
    };
};

const DoqState = doq_stream_state.Handler(DoqStateCtx);
const DoqFlow = doq_stream_flow.Handler(struct {
    pub fn markStreamReady(client: anytype, ctx: *doq_stream.StreamContext) void {
        DoqState.markReady(client, ctx);
    }

    pub fn markStreamWritePending(client: anytype, ctx: *doq_stream.StreamContext) void {
        DoqState.markWritePending(client, ctx);
    }

    pub fn clearStreamWritePending(client: anytype, ctx: *doq_stream.StreamContext) void {
        DoqState.clearWritePending(client, ctx);
    }

    pub fn detachStreamUserData(client: anytype, stream_id: i64) void {
        _ = client;
        _ = stream_id;
    }
});

const DoqFakeConn = struct {
    callback_error: ?anyerror = null,
    io_turn: @import("wizdns").internals.outbound.dns_client.quic_udp_channel.IoTurn = .{},
    pending_packet: @import("wizdns").internals.outbound.dns_client.quic_udp_channel.PendingPacket = .{},
    conn: ?*ngtcp2.Connection = null,
    handshake_complete: bool = false,
    path_storage: ngtcp2.PathStorage = undefined,
    socket: @import("wizdns").platform.compat.socket.socket_t = undefined,
    proxy_assoc: ?ti.transport.socks5.UdpAssociate = null,
};

const DoqClient = struct {
    schedule: dns_client.stream_schedule.Schedule(doq_stream.StreamContext) = .{},
    allocator: std.mem.Allocator,
    conn: ?*DoqFakeConn = null,
    pending_streams: @import("wizdns").runtime.intrusive_list.List(doq_stream.StreamContext, "pending_link") = .{},
    active_streams: @import("wizdns").runtime.intrusive_list.List(doq_stream.StreamContext, "active_link") = .{},
    ready_streams: @import("wizdns").internals.outbound.dns_client.ready_queue.Queue(doq_stream.StreamContext) = .{},
    objects: *ObjectStorage,
    leased_streams: usize = 0,
    writable_streams: dns_client.doq_write_queue.Queue = .{},
    next_stream_deadline_ns: ?u64 = null,
    next_stream_deadline_dirty: bool = false,
    config: struct { address: []const u8, port: u16 } = .{ .address = "unit", .port = 853 },

    pub fn markStreamWritePending(self: *@This(), ctx: *doq_stream.StreamContext) void {
        DoqState.markWritePending(self, ctx);
    }
    pub fn clearStreamWritePending(self: *@This(), ctx: *doq_stream.StreamContext) void {
        DoqState.clearWritePending(self, ctx);
    }
    pub fn noteStreamChanged(self: *@This(), ctx: *doq_stream.StreamContext) void {
        if (ctx.active) self.schedule.mark(ctx);
    }
    pub fn releaseRetainedStream(self: *@This(), ctx: *doq_stream.StreamContext) void {
        DoqState.release(self, ctx);
    }
    fn deinitLists(self: *@This()) void {
        self.schedule.clear();

        self.writable_streams.clear();
    }
};

fn acquireAndReleaseDoqStream(allocator: std.mem.Allocator) !void {
    var client = DoqClient{ .allocator = allocator, .objects = try ObjectStorage.create(allocator, 8) };
    defer client.objects.destroy();
    defer client.deinitLists();
    const ctx = try DoqState.acquire(&client);
    DoqState.release(&client, ctx);
}

test "outbound.dns_client.doq: ready response uses caller allocator" {
    var storage: [4096]u8 = undefined;
    var fixed = std.heap.FixedBufferAllocator.init(&storage);
    var client = DoqClient{ .allocator = fixed.allocator(), .objects = try ObjectStorage.create(fixed.allocator(), 8) };
    defer client.objects.destroy();
    defer client.deinitLists();

    const ctx = try DoqState.acquire(&client);
    ctx.original_dns_id = 0x1234;
    try ctx.response_data.appendSlice(client.allocator, &[_]u8{ 0x00, 0x00 });
    ctx.response_complete = true;
    ctx.reaped = true;

    const result = try DoqState.pollResult(&client, ctx, std.testing.allocator);
    const body = result.ready;
    defer std.testing.allocator.free(body);
    try std.testing.expectEqualSlices(u8, &[_]u8{ 0x12, 0x34 }, body);
}

test "outbound.dns_client.doq: stream acquire releases partial initialization" {
    try std.testing.checkAllAllocationFailures(std.testing.allocator, acquireAndReleaseDoqStream, .{});
}

fn initDoqStackStream(allocator: std.mem.Allocator) !doq_stream.StreamContext {
    return .{
        .allocator = allocator,
        .response_data = try std.ArrayList(u8).initCapacity(allocator, 0),
        .request_data = try allocator.alloc(u8, 0),
    };
}

fn deinitDoqStackStream(ctx: *doq_stream.StreamContext) void {
    ctx.allocator.free(ctx.request_data);
    ctx.response_data.deinit(ctx.allocator);
}

test "outbound.dns_client.doq: writable queue preserves sibling links after removal" {
    const allocator = std.testing.allocator;
    var client = DoqClient{ .allocator = allocator, .objects = try ObjectStorage.create(allocator, 8) };
    defer client.objects.destroy();
    defer client.deinitLists();
    var first = try initDoqStackStream(allocator);
    defer deinitDoqStackStream(&first);
    var second = try initDoqStackStream(allocator);
    defer deinitDoqStackStream(&second);

    DoqState.markWritePending(&client, &first);
    DoqState.markWritePending(&client, &second);
    DoqState.markWritePending(&client, &first);
    try std.testing.expectEqual(@as(usize, 2), client.writable_streams.list.len());

    DoqState.clearWritePending(&client, &first);
    try std.testing.expect(!first.write_pending);
    try std.testing.expect(second.write_pending);
    try std.testing.expect(client.writable_streams.list.first == &second.write_link);

    DoqState.clearWritePending(&client, &second);
    try std.testing.expectEqual(@as(usize, 0), client.writable_streams.list.len());
}

test "outbound.dns_client.doq: flow cancels active stream and clears writable state" {
    const allocator = std.testing.allocator;
    var client = DoqClient{ .allocator = allocator, .objects = try ObjectStorage.create(allocator, 8) };
    defer client.objects.destroy();
    defer client.deinitLists();
    var ctx = try initDoqStackStream(allocator);
    defer deinitDoqStackStream(&ctx);
    var survivor = try initDoqStackStream(allocator);
    defer deinitDoqStackStream(&survivor);

    ctx.stream_id = 7;
    ctx.canceled = true;
    ctx.deadline_ns = 400;
    (&ctx).active = true;
    client.schedule.mark(&ctx);
    client.active_streams.push(&ctx);
    (&survivor).active = true;
    client.schedule.mark(&survivor);
    client.active_streams.push(&survivor);
    client.writable_streams.mark(&ctx);

    try std.testing.expect(try DoqFlow.processChangedStreams(&client));
    try std.testing.expectEqual(@as(usize, 1), client.active_streams.len);
    try std.testing.expectEqual(&survivor, client.active_streams.head.?);
    try std.testing.expectEqual(@as(usize, 0), client.writable_streams.list.len());
    try std.testing.expectEqual(@as(usize, 1), client.ready_streams.len);
    try std.testing.expectEqual(error.Timeout, ctx.failed.?);
    try std.testing.expect(!ctx.write_pending);
    try std.testing.expect(survivor.failed == null);
    try std.testing.expect(client.schedule.nextDeadline() == null);
}

test "outbound.dns_client.doq: flow reaps completed stream without marking failure" {
    const allocator = std.testing.allocator;
    var client = DoqClient{ .allocator = allocator, .objects = try ObjectStorage.create(allocator, 8) };
    defer client.objects.destroy();
    defer client.deinitLists();
    var ctx = try initDoqStackStream(allocator);
    defer deinitDoqStackStream(&ctx);

    ctx.stream_id = 8;
    ctx.response_complete = true;
    ctx.deadline_ns = 500;
    try ctx.response_data.appendSlice(allocator, &[_]u8{ 0x12, 0x34 });
    (&ctx).active = true;
    client.schedule.mark(&ctx);
    client.active_streams.push(&ctx);

    _ = try DoqFlow.processChangedStreams(&client);
    try std.testing.expectEqual(@as(usize, 0), client.active_streams.len);
    try std.testing.expectEqual(@as(usize, 1), client.ready_streams.len);
    try std.testing.expect(ctx.failed == null);
    try std.testing.expect(client.schedule.nextDeadline() == null);
}

test "outbound.dns_client.doq: completed response is ready before ACK while request storage remains retained" {
    const allocator = std.testing.allocator;
    var client = DoqClient{ .allocator = allocator, .objects = try ObjectStorage.create(allocator, 8) };
    defer client.objects.destroy();
    defer client.deinitLists();
    var ctx = try initDoqStackStream(allocator);
    defer deinitDoqStackStream(&ctx);

    ctx.request_data = try allocator.realloc(ctx.request_data, 4);
    ctx.stream_id = 12;
    ctx.response_complete = true;
    (&ctx).active = true;
    client.schedule.mark(&ctx);
    client.active_streams.push(&ctx);

    _ = try DoqFlow.processChangedStreams(&client);
    try std.testing.expectEqual(@as(usize, 1), client.active_streams.len);
    try std.testing.expectEqual(@as(usize, 1), client.ready_streams.len);

    try std.testing.expect(ctx.acknowledgeRequest(4));
    client.schedule.mark(&ctx);
    _ = try DoqFlow.processChangedStreams(&client);
    try std.testing.expectEqual(@as(usize, 0), client.active_streams.len);
    try std.testing.expectEqual(@as(usize, 1), client.ready_streams.len);
}

test "outbound.dns_client.doq: failed stream completes without waiting for request ACK" {
    const allocator = std.testing.allocator;
    var client = DoqClient{ .allocator = allocator, .objects = try ObjectStorage.create(allocator, 8) };
    defer client.objects.destroy();
    defer client.deinitLists();
    var ctx = try initDoqStackStream(allocator);
    defer deinitDoqStackStream(&ctx);
    try ctx.prepare("query", 900);
    ctx.stream_id = 12;
    ctx.failed = error.InvalidDnsPacket;
    (&ctx).active = true;
    client.schedule.mark(&ctx);
    client.active_streams.push(&ctx);
    try std.testing.expect(!ctx.requestStorageCanBeReleased());
    _ = try DoqFlow.processChangedStreams(&client);
    try std.testing.expectEqual(@as(usize, 0), client.active_streams.len);
    try std.testing.expectEqual(@as(usize, 1), client.ready_streams.len);
    try std.testing.expectEqual(error.InvalidDnsPacket, ctx.failed.?);
}

test "outbound.dns_client.doq: short response prefix fails before FIN and request ACK" {
    const allocator = std.testing.allocator;
    for ([_]u8{ 0, 1 }) |length| {
        var client = DoqClient{ .allocator = allocator, .objects = try ObjectStorage.create(allocator, 8) };
        defer client.objects.destroy();
        defer client.deinitLists();
        var ctx = try initDoqStackStream(allocator);
        defer deinitDoqStackStream(&ctx);
        try ctx.prepare("query", 900);
        ctx.stream_id = 12;
        try ctx.receiveResponseData(&.{0}, false);
        try std.testing.expectError(error.InvalidDnsPacket, ctx.receiveResponseData(&.{length}, false));
        ctx.failed = error.InvalidDnsPacket;
        try std.testing.expect(!ctx.response_complete);
        try std.testing.expect(!ctx.requestStorageCanBeReleased());
        (&ctx).active = true;
        client.schedule.mark(&ctx);
        client.active_streams.push(&ctx);
        _ = try DoqFlow.processChangedStreams(&client);
        try std.testing.expectEqual(@as(usize, 0), client.active_streams.len);
        try std.testing.expectEqual(@as(usize, 1), client.ready_streams.len);
        try std.testing.expectEqual(error.InvalidDnsPacket, ctx.failed.?);
    }
}

test "outbound.dns_client.doh3: failed pending request is not submitted after ready queue recovery" {
    const allocator = std.testing.allocator;
    var client = try dns_client.doh3_client.Doh3Client.init(std.testing.io, allocator, .{
        .protocol = .doh3,
        .request_capacity = 8,
        .address = "127.0.0.1",
        .port = 443,
        .tls_config = .{ .insecure_skip_verify = true },
    });
    defer client.deinit();
    const ctx = try client.submitAsync("query", std.math.maxInt(u64));
    ctx.failed = error.ConnectionClosed;
    try H3Flow.submitPendingStreams(&client);
    try std.testing.expectEqual(@as(usize, 0), client.pending_streams.len);
    try std.testing.expectEqual(@as(usize, 0), client.active_streams.len);
    try std.testing.expectEqual(@as(usize, 1), client.ready_streams.len);
    try std.testing.expectEqual(error.ConnectionClosed, ctx.failed.?);
    try std.testing.expectEqual(@as(i64, -1), ctx.stream_id);
}

test "outbound.dns_client.doq: failed pending request is delivered without opening a stream" {
    const allocator = std.testing.allocator;
    var conn = DoqFakeConn{};
    var client = DoqClient{ .allocator = allocator, .conn = &conn, .objects = try ObjectStorage.create(allocator, 8) };
    defer client.objects.destroy();
    defer client.deinitLists();
    var ctx = try initDoqStackStream(allocator);
    defer deinitDoqStackStream(&ctx);
    ctx.failed = error.ConnectionClosed;
    client.pending_streams.push(&ctx);
    try DoqFlow.submitPendingStreams(&client);
    try std.testing.expectEqual(@as(usize, 0), client.pending_streams.len);
    try std.testing.expectEqual(@as(usize, 0), client.active_streams.len);
    try std.testing.expectEqual(@as(usize, 1), client.ready_streams.len);
    try std.testing.expectEqual(error.ConnectionClosed, ctx.failed.?);
    try std.testing.expectEqual(@as(i64, -1), ctx.stream_id);
}

test "outbound.dns_client.doh2: stream submission uses the prepared shared index" {
    const allocator = std.testing.allocator;
    var callbacks: ?*nghttp2.nghttp2_session_callbacks = null;
    try std.testing.expectEqual(@as(c_int, 0), nghttp2.nghttp2_session_callbacks_new(&callbacks));
    defer nghttp2.nghttp2_session_callbacks_del(callbacks);
    var client = H2Client{ .allocator = allocator, .objects = try ObjectStorage.create(allocator, 8) };
    defer client.objects.destroy();
    try std.testing.expectEqual(@as(c_int, 0), nghttp2.nghttp2_session_client_new2(&client.session, callbacks, &client, null));
    defer nghttp2.nghttp2_session_del(client.session);

    defer unbindStreams(&client);
    var ctx = doh2_stream.StreamContext{};
    client.pending_streams.push(&ctx);
    var failing = std.testing.FailingAllocator.init(allocator, .{ .fail_index = 0, .resize_fail_index = 0 });
    client.allocator = failing.allocator();
    try H2Flow.submitPendingStreams(&client);
    try std.testing.expect(ctx.stream_id > 0);
    try std.testing.expectEqual(@as(usize, 0), client.pending_streams.len);
    try std.testing.expectEqual(@as(usize, 1), client.active_streams.len);
    try std.testing.expectEqual(&ctx, client.findActiveStreamById(ctx.stream_id).?);
}

test "outbound.dns_client.doh2: failed pending request completes without peer capacity" {
    const allocator = std.testing.allocator;
    var client = H2Client{ .allocator = allocator, .session = @ptrFromInt(0x1000), .outgoing_stream_capacity = 0, .objects = try ObjectStorage.create(allocator, 8) };
    defer client.objects.destroy();

    var ctx = doh2_stream.StreamContext{ .failed = error.ConnectionClosed };
    client.pending_streams.push(&ctx);
    try H2Flow.submitPendingStreams(&client);
    try std.testing.expectEqual(@as(usize, 0), client.pending_streams.len);
    try std.testing.expectEqual(@as(usize, 1), client.ready_streams.len);
    try std.testing.expectEqual(error.ConnectionClosed, ctx.failed.?);
    try std.testing.expectEqual(@as(i32, -1), ctx.stream_id);
}

test "outbound.dns_client.doh2: stream reset rejects response and preserves earlier failure" {
    const allocator = std.testing.allocator;
    var callbacks: ?*nghttp2.nghttp2_session_callbacks = null;
    try std.testing.expectEqual(@as(c_int, 0), nghttp2.nghttp2_session_callbacks_new(&callbacks));
    defer nghttp2.nghttp2_session_callbacks_del(callbacks);
    var client = H2Client{ .allocator = allocator, .objects = try ObjectStorage.create(allocator, 8) };
    defer client.objects.destroy();
    try std.testing.expectEqual(@as(c_int, 0), nghttp2.nghttp2_session_client_new2(&client.session, callbacks, &client, null));
    defer nghttp2.nghttp2_session_del(client.session);

    defer unbindStreams(&client);
    var ctx = doh2_stream.StreamContext{ .http_status = 200 };
    client.pending_streams.push(&ctx);
    try H2Flow.submitPendingStreams(&client);
    // Materialize the queued stream before invoking its close callback.
    var bytes: ?[*]const u8 = null;
    while (nghttp2.nghttp2_session_mem_send2(client.session, &bytes) > 0) {}
    try std.testing.expectEqual(@as(c_int, 0), H2Callbacks.onStreamCloseCallback(client.session, ctx.stream_id, 2, &client));
    try std.testing.expect(ctx.failed != null);
    try std.testing.expectEqual(error.ConnectionClosed, ctx.failed.?);
    ctx.failed = error.HttpError;
    _ = H2Callbacks.onStreamCloseCallback(client.session, ctx.stream_id, 2, &client);
    try std.testing.expectEqual(error.HttpError, ctx.failed.?);
    H2State.reapFinished(&client);
    try std.testing.expect(client.findActiveStreamById(ctx.stream_id) == null);
    try std.testing.expectEqual(0, client.objects.index.count());
    _ = H2Callbacks.onStreamCloseCallback(client.session, ctx.stream_id, 2, &client);
    try std.testing.expectEqual(error.HttpError, ctx.failed.?);
}

test "outbound.dns_client.doh2: rejected reset retains active request ownership" {
    const allocator = std.testing.allocator;
    var callbacks: ?*nghttp2.nghttp2_session_callbacks = null;
    try std.testing.expectEqual(@as(c_int, 0), nghttp2.nghttp2_session_callbacks_new(&callbacks));
    defer nghttp2.nghttp2_session_callbacks_del(callbacks);
    var client = H2Client{ .allocator = allocator, .objects = try ObjectStorage.create(allocator, 8) };
    defer client.objects.destroy();
    try std.testing.expectEqual(@as(c_int, 0), nghttp2.nghttp2_session_client_new2(&client.session, callbacks, &client, null));
    defer nghttp2.nghttp2_session_del(client.session);

    // Stream zero deterministically makes nghttp2 reject RST_STREAM.
    var ctx = doh2_stream.StreamContext{ .stream_id = 0, .canceled = true };
    (&ctx).active = true;
    client.schedule.mark(&ctx);
    client.active_streams.push(&ctx);
    try std.testing.expectError(error.Nghttp2SubmitResetFailed, H2Flow.cancelCanceledStreams(&client));
    try std.testing.expectEqual(@as(usize, 1), client.active_streams.len);
    try std.testing.expectEqual(@as(usize, 0), client.ready_streams.len);
    try std.testing.expect(!ctx.reaped);
}

test "outbound.dns_client.doh3: final error headers fail before FIN and ignore error body" {
    const allocator = std.testing.allocator;
    var ctx = try doh3_stream.StreamContext.init(allocator, "dns.example", "/dns-query");
    defer ctx.deinit();
    for ([_][]const u8{ "301", "403", "429", "503" }) |status| {
        ctx.resetForPool();
        doh3_response.applyHeader(&ctx, ":status", status);
        try std.testing.expect(ctx.failed != null);
        try std.testing.expectEqual(error.HttpError, ctx.failed.?);
        try std.testing.expect(!ctx.response_complete);
        try doh3_response.appendData(&ctx, "error body", 10);
        try std.testing.expectEqual(@as(usize, 0), ctx.response_data.items.len);
    }
    ctx.resetForPool();
    doh3_response.applyHeader(&ctx, ":status", "103");
    try std.testing.expect(ctx.failed == null);
    doh3_response.applyHeader(&ctx, ":status", "200");
    try std.testing.expect(ctx.failed == null);
    ctx.failed = error.PayloadTooLarge;
    doh3_response.applyHeader(&ctx, ":status", "503");
    doh3_response.endStream(&ctx);
    try std.testing.expectEqual(error.PayloadTooLarge, ctx.failed.?);
}

test "outbound.dns_client.doh3: empty response completes as failure without request ACK" {
    const allocator = std.testing.allocator;
    var client = H3Client{ .allocator = allocator, .objects = try ObjectStorage.create(allocator, 8) };
    defer client.objects.destroy();
    defer client.deinitLists();
    var ctx = try doh3_stream.StreamContext.init(allocator, "dns.example", "/dns-query");
    defer ctx.deinit();
    for ([_][]const u8{ "", "x" }) |body| {
        try ctx.prepare("dns.example", "/dns-query", "query", 0x7175, 900);
        doh3_response.applyHeader(&ctx, ":status", "200");
        try doh3_response.appendData(&ctx, body.ptr, body.len);
        doh3_response.endStream(&ctx);
        try std.testing.expect(ctx.failed != null);
        try std.testing.expectEqual(error.EmptyResponse, ctx.failed.?);
        try std.testing.expect(!ctx.requestStorageCanBeReleased());
        (&ctx).active = true;
        client.schedule.mark(&ctx);
        client.active_streams.push(&ctx);
        _ = try H3Flow.processChangedStreams(&client);
        try std.testing.expectEqual(@as(usize, 0), client.active_streams.len);
        try std.testing.expectEqual(@as(usize, 1), client.ready_streams.len);
        _ = client.ready_streams.pop();
    }
}

test "outbound.dns_client.doh3: reset response failure reaps before full stream close" {
    const allocator = std.testing.allocator;
    var client = H3Client{ .allocator = allocator, .objects = try ObjectStorage.create(allocator, 8) };
    defer client.objects.destroy();
    defer client.deinitLists();
    var ctx = try doh3_stream.StreamContext.init(allocator, "dns.example", "/dns-query");
    defer ctx.deinit();
    try ctx.prepare("dns.example", "/dns-query", "query", 0x7175, 900);
    doh3_response.applyHeader(&ctx, ":status", "200");
    try doh3_response.appendData(&ctx, "partial", 7);
    doh3_response.failOnStreamClosed(&ctx);
    try std.testing.expectEqual(error.ConnectionClosed, ctx.failed.?);
    try std.testing.expect(!ctx.stream_closed);
    try std.testing.expect(!ctx.requestStorageCanBeReleased());
    (&ctx).active = true;
    client.schedule.mark(&ctx);
    client.active_streams.push(&ctx);
    _ = try H3Flow.processChangedStreams(&client);
    try std.testing.expectEqual(@as(usize, 0), client.active_streams.len);
    try std.testing.expectEqual(@as(usize, 1), client.ready_streams.len);
    try std.testing.expectEqual(error.ConnectionClosed, ctx.failed.?);
}

test "outbound DoQ: missing connection fails without retaining stream references" {
    var client = DoqClient{ .allocator = std.testing.allocator, .objects = try ObjectStorage.create(std.testing.allocator, 8) };
    defer client.objects.destroy();
    defer client.deinitLists();
    try std.testing.expectError(error.ProtocolHandlerNotInitialized, DoqFlow.submitPendingStreams(&client));
    try std.testing.expect(client.writable_streams.list.first == null);
}

test "DoH1 request encoding reserves once and keeps failure unpublished" {
    const allocator = std.testing.allocator;
    const prefix = "POST /dns-query HTTP/1.1\r\nContent-Length: ";
    const query = "dns";
    var failing = std.testing.FailingAllocator.init(allocator, .{ .fail_index = 1 });
    var request: doh1_request_context.RequestContext = .{};
    defer request.deinit(failing.allocator());
    try request.prepare(failing.allocator(), query, 1, prefix);
    try std.testing.expectEqualStrings(prefix ++ "3\r\nConnection: keep-alive\r\n\r\ndns", request.request_data.items);
    try request.prepare(failing.allocator(), query, 2, prefix);
    try std.testing.expectEqual(@as(u16, 2), request.original_dns_id);
    var no_memory = std.testing.FailingAllocator.init(allocator, .{ .fail_index = 0, .resize_fail_index = 0 });
    var empty: doh1_request_context.RequestContext = .{};
    defer empty.deinit(no_memory.allocator());
    try std.testing.expectError(error.OutOfMemory, empty.prepare(no_memory.allocator(), query, 1, prefix));
    try std.testing.expectEqual(@as(usize, 0), empty.request_data.items.len);
    try std.testing.expectEqual(@as(u16, 0), empty.original_dns_id);
}

fn consumeBeforeAck(comptime Client: type, comptime State: type, comptime Flow: type) !void {
    const allocator = std.testing.allocator;
    var client: Client = .{ .allocator = allocator, .objects = try ObjectStorage.create(allocator, 8) };
    defer client.objects.destroy();
    defer client.deinitLists();
    const ctx = try State.acquire(&client);
    if (Client == H3Client) {
        try ctx.prepare("dns.example", "/dns-query", "query", 0x1234, 900);
        ctx.http_status = 200;
    } else try ctx.prepare("query", 900);
    ctx.original_dns_id = 0x1234;
    ctx.token = 17;
    ctx.stream_id = 35;
    ctx.response_complete = true;
    try ctx.response_data.appendSlice(allocator, &.{ 0, 0, 0x81, 0x80 });
    ctx.active = true;
    client.active_streams.push(ctx);
    if (Client == H3Client) client.objects.bindObject(&client, ctx.stream_id, ctx);
    client.schedule.mark(ctx);
    _ = try Flow.processChangedStreams(&client);
    const result = (try State.takeReadyResult(&client, allocator)).?;
    defer allocator.free(result.result.ready);
    try std.testing.expectEqual(@as(usize, 17), result.token);
    try std.testing.expectEqualSlices(u8, &.{ 0x12, 0x34, 0x81, 0x80 }, result.result.ready);
    try std.testing.expectEqual(@as(usize, 0), client.ready_streams.len);
    try std.testing.expectEqual(@as(usize, 1), client.active_streams.len);
    try std.testing.expect(ctx.response_consumed);
    try std.testing.expect(!ctx.requestStorageCanBeReleased());
    try std.testing.expect(ctx.request_data.len != 0);
    try std.testing.expect(ctx.acknowledgeRequest(ctx.request_data.len));
    client.schedule.mark(ctx);
    _ = try Flow.processChangedStreams(&client);
    try std.testing.expectEqual(@as(usize, 0), client.active_streams.len);
    try std.testing.expectEqual(@as(usize, 0), client.ready_streams.len);
    if (Client == H3Client) try std.testing.expectEqual(@as(usize, 0), client.objects.index.count());
}

test "QUIC response consumption retains request storage until ACK without duplicate delivery" {
    try consumeBeforeAck(H3Client, H3State, H3Flow);
    try consumeBeforeAck(DoqClient, DoqState, DoqFlow);
}

test "stream schedule processes one changed stream and drains increasing deadlines" {
    const Stream = struct {
        token: u64 = 0,
        deadline_ns: ?u64 = null,
        deadline_link: @import("wizdns").runtime.intrusive_deadline_queue.Node(@This()) = .{},
        change_queued: bool = false,
        changed_next: ?*@This() = null,
    };
    var streams: [256]Stream = @splat(.{});
    var schedule: dns_client.stream_schedule.Schedule(Stream) = .{};
    defer schedule.clear();
    for (&streams, 0..) |*stream, i| {
        stream.token = i;
        stream.deadline_ns = i + 1000;
        schedule.add(stream);
    }
    streams[0].deadline_ns = 4000;
    schedule.add(&streams[0]);
    try std.testing.expectEqual(@as(?u64, 1001), schedule.nextDeadline());
    streams[0].deadline_ns = null;
    schedule.add(&streams[0]);
    try std.testing.expect(!streams[0].deadline_link.queued);
    streams[0].deadline_ns = 1000;
    schedule.add(&streams[0]);
    schedule.mark(&streams[123]);
    schedule.mark(&streams[123]);
    try std.testing.expectEqual(&streams[123], schedule.pop().?);
    try std.testing.expect(schedule.pop() == null);
    for (&streams, 0..) |*stream, i| {
        try std.testing.expectEqual(@as(?u64, i + 1000), schedule.nextDeadline());
        schedule.remove(stream);
        try std.testing.expect(!stream.deadline_link.queued);
    }
    try std.testing.expect(schedule.nextDeadline() == null);
    schedule.add(&streams[0]);
    schedule.mark(&streams[0]);
    schedule.clear();
    try std.testing.expect(!streams[0].deadline_link.queued and !streams[0].change_queued);
    try std.testing.expect(streams[0].changed_next == null);
    var replacement: dns_client.stream_schedule.Schedule(Stream) = .{};
    defer replacement.clear();
    replacement.add(&streams[0]);
    replacement.mark(&streams[0]);
    try std.testing.expectEqual(&streams[0], replacement.pop().?);
    try std.testing.expectEqual(@as(?u64, 1000), replacement.nextDeadline());
}

test "H2 complete response survives a later connection failure in the same owner turn" {
    const allocator = std.testing.allocator;
    var client: H2Client = .{ .allocator = allocator, .objects = try ObjectStorage.create(allocator, 8) };
    defer client.objects.destroy();
    defer H2State.deinitStreams(&client);
    const ctx = try H2State.acquire(&client);
    try ctx.prepare(allocator, &.{ 0x12, 0x34 }, 1000, 0x1234, 4096);
    try ctx.response_data.appendSlice(allocator, &.{ 0, 0, 0x81, 0x80 });
    ctx.http_status = 200;
    ctx.response_complete = true;
    ctx.active = true;
    ctx.stream_id = 1;
    client.active_streams.push(ctx);
    client.objects.bindObject(&client, 1, ctx);
    client.schedule.mark(ctx);
    H2State.failAll(&client, error.ConnectionClosed);
    const result = (try H2State.takeReadyResult(&client, allocator)).?;
    defer allocator.free(result.result.ready);
    try std.testing.expectEqualSlices(u8, &.{ 0x12, 0x34, 0x81, 0x80 }, result.result.ready);
    try std.testing.expectEqual(@as(usize, 0), client.active_streams.len);
}

fn unbindStreams(client: anytype) void {
    var next = client.active_streams.head;
    while (next) |ctx| : (next = ctx.active_link.next) client.objects.unbindObject(client, ctx.stream_id);
}

test "outbound.dns_client.doh2: native DATA callback preserves local allocation failure" {
    const allocator = std.testing.allocator;
    var callbacks: ?*nghttp2.nghttp2_session_callbacks = null;
    try std.testing.expectEqual(@as(c_int, 0), nghttp2.nghttp2_session_callbacks_new(&callbacks));
    defer nghttp2.nghttp2_session_callbacks_del(callbacks);
    nghttp2.nghttp2_session_callbacks_set_on_data_chunk_recv_callback(callbacks, H2Callbacks.onDataChunkRecvCallback);
    var client = H2Client{ .allocator = allocator, .objects = try ObjectStorage.create(allocator, 2) };
    defer client.objects.destroy();
    try std.testing.expectEqual(@as(c_int, 0), nghttp2.nghttp2_session_client_new2(&client.session, callbacks, &client, null));
    defer nghttp2.nghttp2_session_del(client.session);
    defer unbindStreams(&client);
    var ctx = doh2_stream.StreamContext{};
    defer ctx.response_data.deinit(allocator);
    client.pending_streams.push(&ctx);
    try H2Flow.submitPendingStreams(&client);
    var bytes: ?[*]const u8 = null;
    while (nghttp2.nghttp2_session_mem_send2(client.session, &bytes) > 0) {}
    // Empty peer SETTINGS, then HPACK static :status=200 on stream 1.
    const headers = [_]u8{ 0, 0, 0, 4, 0, 0, 0, 0, 0, 0, 0, 1, 1, 4, 0, 0, 0, 1, 0x88 };
    try std.testing.expectEqual(@as(isize, headers.len), nghttp2.nghttp2_session_mem_recv2(client.session, &headers, headers.len));
    var failing = std.testing.FailingAllocator.init(allocator, .{ .fail_index = 0, .resize_fail_index = 0 });
    client.allocator = failing.allocator();
    const data = [_]u8{ 0, 0, 2, 0, 0, 0, 0, 0, 1, 0x12, 0x34 };
    try std.testing.expectEqual(nghttp2.NGHTTP2_ERR_CALLBACK_FAILURE, nghttp2.nghttp2_session_mem_recv2(client.session, &data, data.len));
    try std.testing.expectEqual(@as(?anyerror, error.OutOfMemory), client.callback_error);
    try std.testing.expectEqual(error.OutOfMemory, ctx.failed.?);
    try std.testing.expect(ctx.change_queued);
}
