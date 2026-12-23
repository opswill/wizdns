// Query operation contract tests.

const std = @import("std");
const wizdns = @import("wizdns");

const operation = wizdns.query.operation;
const upstreams = wizdns.upstream;
const upstream_async = wizdns.upstream.async_operation;
const ResponseBody = wizdns.runtime.response_body.ResponseBody;
const metrics = wizdns.observability.metrics;
const metrics_registry = wizdns.observability.metrics_registry;
const config_types = wizdns.config.types;
const dns = wizdns.wire.dns;
const buildDnsQuery = @import("../../support/dns/dns_helpers.zig").buildDnsQuery;
const cacheOptions = @import("../../support/cache_options.zig").make;

fn buildAResponse(allocator: std.mem.Allocator, query: []const u8, ttl: u32) ![]u8 {
    var question_end: usize = 12;
    while (query[question_end] != 0) question_end += 1 + query[question_end];
    question_end += 5;
    var response = try allocator.alloc(u8, question_end + 16);
    @memcpy(response[0..question_end], query[0..question_end]);
    std.mem.writeInt(u16, response[2..4], 0x8180, .big);
    std.mem.writeInt(u16, response[6..8], 1, .big);
    std.mem.writeInt(u16, response[8..10], 0, .big);
    std.mem.writeInt(u16, response[10..12], 0, .big);
    response[question_end] = 0xc0;
    response[question_end + 1] = 0x0c;
    std.mem.writeInt(u16, response[question_end + 2 ..][0..2], 1, .big);
    std.mem.writeInt(u16, response[question_end + 4 ..][0..2], 1, .big);
    std.mem.writeInt(u32, response[question_end + 6 ..][0..4], ttl, .big);
    std.mem.writeInt(u16, response[question_end + 10 ..][0..2], 4, .big);
    response[question_end + 12 ..][0..4].* = .{ 1, 2, 3, 4 };
    return response;
}

const CancelCounter = struct {
    count: *usize,

    fn cancel(self: *CancelCounter) void {
        self.count.* += 1;
    }
};

const CancelPublicationCounter = struct {
    count: *usize,

    fn publish(ctx: *anyopaque, _: upstream_async.CancelData) bool {
        const self: *@This() = @ptrCast(@alignCast(ctx));
        self.count.* += 1;
        return false;
    }
};

fn ignoreCompletion(ctx: *anyopaque, generation: u64, completion: operation.UpstreamCompletion) void {
    _ = ctx;
    _ = generation;
    var owned = completion;
    owned.deinit();
}

test "query.operation: response commit preserves allocated body without copying" {
    const allocator = std.testing.allocator;
    var server = upstreams.Server{ .name = "primary", .allocator = allocator, .resolver = undefined };
    var dispatcher = wizdns.query.Dispatcher{
        .upstream = .{ .server = &server },
        .refresh_queue = try wizdns.query.RefreshQueue.init(std.testing.io, allocator, 1, 1),
        .allocator = allocator,
    };
    defer dispatcher.refresh_queue.deinit();
    var op = operation.Operation.init();
    defer op.deinit();
    var ctx: u8 = 0;
    const packet = try buildDnsQuery(allocator, 0x1234, "example.test", 1);
    defer allocator.free(packet);
    var step = try op.startForwardOnly(.{
        .dispatcher = &dispatcher,
        .target = dispatcher.upstream,
        .query_packet = packet,
        .request_id = "OWNED001".*,
        .allocator = allocator,
        .completion_ctx = &ctx,
        .completion_fn = ignoreCompletion,
    });
    defer step.deinit();
    const response = try buildAResponse(allocator, packet, 60);
    var result = op.resumeUpstream(step.pending_upstream.request.generation, .{ .ok = .{
        .body = ResponseBody.allocatorOwned(allocator, response),
        .effective_rcode = 0,
    } });
    defer result.deinit();
    try std.testing.expect(result == .final_response);
    try std.testing.expect(result.final_response.body == .owned_allocator);
    try std.testing.expectEqual(response.ptr, result.final_response.body.slice().ptr);
}

test "query.operation: stale completion releases response body" {
    var op = operation.Operation.init();
    _ = try op.beginPending();

    const bytes = try std.testing.allocator.dupe(u8, "stale");
    var completion = operation.UpstreamCompletion{
        .ok = .{ .body = ResponseBody.allocatorOwned(std.testing.allocator, bytes), .effective_rcode = 0 },
    };

    try std.testing.expect(!op.acceptCompletion(999, &completion));
    try std.testing.expect(std.meta.activeTag(completion) == .canceled);
}

test "query.operation: cancel rejects late completion" {
    var op = operation.Operation.init();
    const generation = try op.beginPending();
    op.cancel();

    var completion = operation.UpstreamCompletion{ .canceled = {} };
    try std.testing.expect(!op.acceptCompletion(generation, &completion));
    try std.testing.expect(op.isCanceled());
}

test "query.operation: cancel during completion remains canceled" {
    var op = operation.Operation.init();
    const generation = try op.beginPending();

    var completion = operation.UpstreamCompletion{ .canceled = {} };
    try std.testing.expect(op.acceptCompletion(generation, &completion));
    op.cancel();
    op.finishCompletion();

    try std.testing.expect(op.isCanceled());
}

test "query.operation: submitStep keeps ready result with caller" {
    var op = operation.Operation.init();

    var result = try op.submitStep(.{ .failed = error.UpstreamFailed });
    defer switch (result) {
        .ready => |*step| step.deinit(),
        .submitted => {},
    };

    switch (result) {
        .ready => |step| switch (step) {
            .failed => |err| try std.testing.expectEqual(error.UpstreamFailed, err),
            else => return error.UnexpectedResult,
        },
        else => return error.UnexpectedResult,
    }
}

test "query.operation: stale submission leaves the current request and completion intact" {
    const allocator = std.testing.allocator;
    var server = upstreams.Server{ .name = "primary", .allocator = allocator, .resolver = undefined };
    var op = operation.Operation.init();
    defer op.deinit();
    const old_generation = try op.beginPending();
    op.finishCompletion();

    const query = try buildDnsQuery(allocator, 1, "current.test", 1);
    defer allocator.free(query);
    var current = try op.startForwardOnly(.{
        .target = .{ .server = &server },
        .query_packet = query,
        .request_id = "CURRENT1".*,
        .allocator = allocator,
        .completion_ctx = &op,
        .completion_fn = ignoreCompletion,
    });
    defer current.deinit();
    var stale = current.pending_upstream;
    stale.request.generation = old_generation;
    try std.testing.expectError(error.StaleOperation, op.submitPendingUpstream(stale));
    try std.testing.expect(op.pending_query != null);
    try std.testing.expectEqualSlices(u8, query, op.pending_query.?.packet);
    var completion: operation.UpstreamCompletion = .canceled;
    try std.testing.expect(op.acceptCompletion(current.pending_upstream.request.generation, &completion));
    op.finishCompletion();
}

test "query.operation: submitStep propagates runtime initialization failure" {
    const allocator = std.testing.allocator;
    var server = upstreams.Server{
        .name = "unsupported",
        .allocator = allocator,
        .resolver = .{
            .workers = 1,
            .name = "unsupported",
            .allocator = allocator,
            .query_limit = wizdns.runtime.limits.DEFAULT_UPSTREAM_QUERY_CONCURRENCY,
            .protocol_type = .tcp,
        },
    };
    defer server.deinit();
    var ctx: u8 = 0;
    var op = operation.Operation.init();
    defer op.deinit();
    const generation = try op.beginPending();
    const query = try buildDnsQuery(allocator, 0x1234, "unsupported.test", 1);
    defer allocator.free(query);

    try std.testing.expectError(error.ProtocolHandlerNotInitialized, op.submitStep(.{ .pending_upstream = .{
        .target = .{ .server = &server },
        .request = .{
            .name = "unsupported.test",
            .qtype = 1,
            .query_packet = query,
            .request_id = [_]u8{ 'U', 'N', 'S', 'U', 'P', 'P', '0', '1' },
            .generation = generation,
            .completion_ctx = &ctx,
            .completion_fn = ignoreCompletion,
        },
    } }));
}

test "query.operation: startForwardOnly returns owned pending upstream request" {
    const allocator = std.testing.allocator;
    var limited = std.testing.FailingAllocator.init(allocator, .{ .fail_index = 1 });
    var server: upstreams.Server = undefined;
    var ctx: u8 = 0;
    var op = operation.Operation.init();
    defer op.deinit();

    const query = try buildDnsQuery(allocator, 0x1234, "Example.Test", 28);
    defer allocator.free(query);

    var result = try op.startForwardOnly(.{
        .target = .{ .server = &server },
        .query_packet = query,
        .request_id = [_]u8{ 'S', 'T', 'A', 'R', 'T', '0', '0', '1' },
        .allocator = limited.allocator(),
        .completion_ctx = &ctx,
        .completion_fn = ignoreCompletion,
        .deadline_ns = 42,
    });
    defer result.deinit();

    switch (result) {
        .pending_upstream => |pending| {
            try std.testing.expectEqual(@as(u16, 28), pending.request.qtype);
            try std.testing.expectEqual(@as(u64, 1), pending.request.generation);
            try std.testing.expectEqual(@as(?u64, 42), pending.request.deadline_ns);
            try std.testing.expectEqualStrings("Example.Test", pending.request.name);
            try std.testing.expectEqualSlices(u8, query, pending.request.query_packet);
            try std.testing.expect(pending.request.query_packet.ptr != query.ptr);

            query[13] = 'x';
            try std.testing.expectEqual(@as(u8, 'E'), pending.request.query_packet[13]);
        },
        else => return error.UnexpectedResult,
    }
}

test "query.operation: pending storage allocation failure leaves no owned request" {
    const allocator = std.testing.allocator;
    var limited = std.testing.FailingAllocator.init(allocator, .{ .fail_index = 0 });
    var server = upstreams.Server{ .name = "primary", .allocator = allocator, .resolver = undefined };
    var ctx: u8 = 0;
    var op = operation.Operation.init();
    defer op.deinit();
    const query = try buildDnsQuery(allocator, 0x1234, "Example.Test", 28);
    defer allocator.free(query);
    try std.testing.expectError(error.OutOfMemory, op.startForwardOnly(.{
        .target = .{ .server = &server },
        .query_packet = query,
        .request_id = "OWNEROOM".*,
        .allocator = limited.allocator(),
        .completion_ctx = &ctx,
        .completion_fn = ignoreCompletion,
    }));
    try std.testing.expect(op.pending_query == null);
    try std.testing.expect(op.original_request == null);
}

test "query.operation: startForwardOnly reports invalid query without pending state" {
    var server: upstreams.Server = undefined;
    var ctx: u8 = 0;
    var op = operation.Operation.init();
    defer op.deinit();

    var result = try op.startForwardOnly(.{
        .target = .{ .server = &server },
        .query_packet = "\x00\x01",
        .request_id = [_]u8{ 'B', 'A', 'D', 'Q', 'U', 'E', 'R', 'Y' },
        .allocator = std.testing.allocator,
        .completion_ctx = &ctx,
        .completion_fn = ignoreCompletion,
    });
    defer result.deinit();

    switch (result) {
        .failed => |err| try std.testing.expectEqual(error.PacketTooShort, err),
        else => return error.UnexpectedResult,
    }
}

test "query.operation: invalid requests use DNS server error semantics without upstream state" {
    const allocator = std.testing.allocator;
    var server: upstreams.Server = undefined;
    var ctx: u8 = 0;
    const base = try buildDnsQuery(allocator, 0x4321, "invalid.example", 1);
    defer allocator.free(base);

    const Mutation = enum { response, opcode, reserved_z, request_rcode, questions, answer, trailing, malformed_edns };
    for ([_]Mutation{ .response, .opcode, .reserved_z, .request_rcode, .questions, .answer, .trailing, .malformed_edns }) |mutation| {
        var packet = try allocator.dupe(u8, base);
        defer allocator.free(packet);
        if (mutation == .trailing) {
            packet = try allocator.realloc(packet, packet.len + 1);
            packet[packet.len - 1] = 0;
        } else if (mutation == .malformed_edns) {
            packet = try allocator.realloc(packet, packet.len + 16);
            std.mem.writeInt(u16, packet[10..12], 1, .big);
            @memcpy(packet[packet.len - 16 ..], &[_]u8{
                0, // root owner name
                0, 41, // OPT
                4, 208, // UDP payload size 1232
                0, 0, 0, 0, // TTL
                0, 5, // RDLENGTH
                0, 8, 0, 4, 1, // truncated option payload
            });
        } else switch (mutation) {
            .response => packet[2] |= 0x80,
            .opcode => packet[2] |= 0x08,
            .reserved_z => packet[3] |= 0x40,
            .request_rcode => packet[3] |= 0x01,
            .questions => std.mem.writeInt(u16, packet[4..6], 2, .big),
            .answer => std.mem.writeInt(u16, packet[6..8], 1, .big),
            .trailing, .malformed_edns => unreachable,
        }

        var op = operation.Operation.init();
        defer op.deinit();
        var result = try op.startForwardOnly(.{
            .target = .{ .server = &server },
            .query_packet = packet,
            .request_id = [_]u8{ 'F', 'O', 'R', 'M', 'E', 'R', 'R', '1' },
            .allocator = allocator,
            .completion_ctx = &ctx,
            .completion_fn = ignoreCompletion,
        });
        defer result.deinit();

        switch (result) {
            .final_response => |response| {
                const header = try dns.parseHeader(response.body.slice());
                try std.testing.expect(mutation != .response);
                try std.testing.expectEqual(
                    @as(u4, if (mutation == .opcode) dns.rcode.NOTIMP else dns.rcode.FORMERR),
                    header.rcode,
                );
                try std.testing.expectEqual(@as(u1, 1), header.qr);
                try std.testing.expectEqual(@as(u4, if (mutation == .opcode) 1 else 0), header.opcode);
            },
            .drop => try std.testing.expectEqual(Mutation.response, mutation),
            else => return error.UnexpectedResult,
        }
    }
}

test "query.operation: records client metrics and excludes internal refresh" {
    const allocator = std.testing.allocator;
    const listeners = [_]config_types.Listener{.{
        .name = "udp-main",
        .protocol = "udp",
        .address = "127.0.0.1",
        .port = 53,
    }};
    const collector = try metrics.MetricsCollector.init(std.testing.io, allocator, &listeners, &.{}, &.{});
    defer collector.deinit();
    metrics_registry.attachMetricsCollector(collector);
    defer metrics_registry.clearMetricsCollector(collector);

    var server: upstreams.Server = undefined;
    var ctx: u8 = 0;
    var op = operation.Operation.init();
    defer op.deinit();

    var result = try op.startForwardOnly(.{
        .target = .{ .server = &server },
        .query_packet = "\x00\x01",
        .request_id = [_]u8{ 'M', 'E', 'T', 'R', 'I', 'C', '0', '1' },
        .listener_name = "udp-main",
        .allocator = allocator,
        .completion_ctx = &ctx,
        .completion_fn = ignoreCompletion,
    });
    defer result.deinit();

    const response_cache = try wizdns.cache.ResponseCache.init(allocator, cacheOptions(4, 1024 * 1024));
    defer response_cache.deinit();
    const query = try buildDnsQuery(allocator, 0x1234, "Metrics-Cache.Test", 1);
    defer allocator.free(query);
    const response = try buildAResponse(allocator, query, 60);
    defer allocator.free(response);
    var cache_server = upstreams.Server{ .name = "primary", .allocator = allocator, .resolver = undefined };
    var dispatcher = wizdns.query.Dispatcher{
        .upstream = .{ .server = &cache_server },
        .response_cache = response_cache,
        .refresh_queue = try wizdns.query.RefreshQueue.init(std.testing.io, allocator, 1, 1),
        .allocator = allocator,
    };
    defer dispatcher.refresh_queue.deinit();
    try std.testing.expect(wizdns.query.cache_write.response(response_cache, .{
        .listener_name = "udp-main",
        .query_packet = query,
        .normalized_qname = "metrics-cache.test",
        .qtype = 1,
        .qclass = 1,
        .upstream_name = "primary",
        .matched_rule_index = null,
        .transport_profile = .datagram,
    }, response, wizdns.cache.policy_epoch.current(), "prime"));
    var cache_op = operation.Operation.init();
    defer cache_op.deinit();
    var cache_result = try cache_op.startForwardOnly(.{
        .dispatcher = &dispatcher,
        .target = .{ .server = &cache_server },
        .query_packet = query,
        .request_id = [_]u8{ 'M', 'E', 'T', 'C', 'A', 'C', 'H', 'E' },
        .listener_name = "udp-main",
        .allocator = allocator,
        .completion_ctx = &ctx,
        .completion_fn = ignoreCompletion,
    });
    defer cache_result.deinit();
    try std.testing.expect(std.meta.activeTag(cache_result) == .final_response);

    var refresh_op = operation.Operation.init();
    defer refresh_op.deinit();
    var refresh_pending = try refresh_op.startForwardOnly(.{
        .dispatcher = &dispatcher,
        .target = .{ .server = &cache_server },
        .query_packet = query,
        .request_id = [_]u8{ 'R', 'E', 'F', 'R', 'E', 'S', 'H', '1' },
        .listener_name = "udp-main",
        .allocator = allocator,
        .completion_ctx = &ctx,
        .completion_fn = ignoreCompletion,
        .bypass_cache = true,
        .record_client_metrics = false,
    });
    defer refresh_pending.deinit();
    const refresh_generation = switch (refresh_pending) {
        .pending_upstream => |pending| pending.request.generation,
        else => return error.UnexpectedResult,
    };
    const refresh_response = try allocator.dupe(u8, response);
    var refresh_result = refresh_op.resumeUpstream(refresh_generation, .{
        .ok = .{ .body = ResponseBody.allocatorOwned(allocator, refresh_response), .effective_rcode = 0 },
    });
    defer refresh_result.deinit();
    try std.testing.expect(std.meta.activeTag(refresh_result) == .final_response);

    var snapshot = try collector.snapshot(allocator);
    defer snapshot.deinit(allocator);
    try std.testing.expectEqual(@as(u64, 2), snapshot.dns.request_duration.count);
    try std.testing.expectEqual(@as(u64, 2), snapshot.listeners[0].request_duration.count);
    try std.testing.expectEqual(@as(u64, 1), snapshot.dns.requests_total);
    try std.testing.expectEqual(@as(u64, 1), snapshot.listeners[0].requests);
    try std.testing.expectEqual(@as(u64, 1), snapshot.dns.responses_total);
    try std.testing.expectEqual(@as(u64, 1), snapshot.dns.response_size.count);
    try std.testing.expectEqual(@as(u64, 1), snapshot.listeners[0].responses);
}

test "query.operation: response cache refresh preserves original query and write intent" {
    const allocator = std.testing.allocator;
    var options = cacheOptions(4, 1024 * 1024);
    options.prefetch_threshold = 1;
    const response_cache = try wizdns.cache.ResponseCache.init(allocator, options);
    defer response_cache.deinit();

    var server = upstreams.Server{
        .name = "primary",
        .allocator = allocator,
        .resolver = undefined,
    };
    var upstream_map = std.StringHashMap(upstreams.Upstream).init(allocator);
    defer upstream_map.deinit();
    try upstream_map.put("primary", .{ .server = &server });
    const rules = [_]config_types.Rule{.{
        .name = "modify-before-cache",
        .request = &[_]config_types.RequestRule{.{
            .match = .{ .qname = .{ .full = &[_][]const u8{"cache-hit.test"} } },
            .actions = &[_]config_types.Action{
                .{ .modify = .{ .set = .{ .edns = .{ .ecs = "1.2.3.0/24" } } } },
                .{ .forward = .{ .upstream = "primary" } },
            },
        }},
    }};
    var engine = try wizdns.rules.RuleEngine.init(&rules, null, std.heap.page_allocator);
    defer engine.deinit();
    var dispatcher = wizdns.query.Dispatcher{
        .upstream = .{ .server = &server },
        .upstream_map = &upstream_map,
        .rules_engine = &engine,
        .refresh_queue = try wizdns.query.RefreshQueue.init(std.testing.io, allocator, 2, 1),
        .allocator = allocator,
    };
    defer dispatcher.refresh_queue.deinit();

    const query = try buildDnsQuery(allocator, 0x1234, "cache-hit.test", 1);
    defer allocator.free(query);
    var ctx: u8 = 0;
    var prime_op = operation.Operation.init();
    defer prime_op.deinit();
    var prime = try prime_op.startForwardOnly(.{
        .dispatcher = &dispatcher,
        .target = .{ .server = &server },
        .query_packet = query,
        .request_id = [_]u8{ 'C', 'A', 'C', 'H', 'E', 'P', 'R', 'E' },
        .listener_name = "udp-main",
        .allocator = allocator,
        .completion_ctx = &ctx,
        .completion_fn = ignoreCompletion,
    });
    defer prime.deinit();
    const forwarded_query = switch (prime) {
        .pending_upstream => |pending| try allocator.dupe(u8, pending.request.query_packet),
        .failed => |err| return err,
        .final_response, .drop => return error.UnexpectedResult,
    };
    defer allocator.free(forwarded_query);
    try std.testing.expect(!std.mem.eql(u8, query, forwarded_query));

    dispatcher.response_cache = response_cache;
    const response = try buildAResponse(allocator, forwarded_query, 60);
    defer allocator.free(response);
    try std.testing.expect(wizdns.query.cache_write.response(response_cache, .{
        .listener_name = "udp-main",
        .query_packet = forwarded_query,
        .normalized_qname = "cache-hit.test",
        .qtype = 1,
        .qclass = 1,
        .upstream_name = "primary",
        .matched_rule_index = 0,
        .transport_profile = .datagram,
    }, response, wizdns.cache.policy_epoch.current(), "prime"));

    var op = operation.Operation.init();
    defer op.deinit();
    var result = try op.startForwardOnly(.{
        .dispatcher = &dispatcher,
        .target = .{ .server = &server },
        .query_packet = query,
        .request_id = [_]u8{ 'C', 'A', 'C', 'H', 'E', 'H', 'I', 'T' },
        .listener_name = "udp-main",
        .allocator = allocator,
        .completion_ctx = &ctx,
        .completion_fn = ignoreCompletion,
    });
    defer result.deinit();
    try std.testing.expect(std.meta.activeTag(result) == .final_response);

    var refresh = dispatcher.refresh_queue.get() orelse return error.TestExpectedRefreshRequest;
    defer dispatcher.refresh_queue.complete(&refresh);
    try std.testing.expectEqual(wizdns.query.response_commit.WriteMode.response_only, refresh.write_mode);
    try std.testing.expectEqualSlices(u8, query, refresh.query_packet);
}

test "query.response_commit: response refresh does not promote into packet cache" {
    const allocator = std.testing.allocator;
    const packet_cache = try wizdns.cache.PacketCache.init(allocator, cacheOptions(4, 1024 * 1024));
    defer packet_cache.deinit();
    const response_cache = try wizdns.cache.ResponseCache.init(allocator, cacheOptions(4, 1024 * 1024));
    defer response_cache.deinit();

    const query = try buildDnsQuery(allocator, 0x1234, "refresh.test", 1);
    defer allocator.free(query);
    const response = try buildAResponse(allocator, query, 60);
    defer allocator.free(response);
    const dispatcher = .{
        .packet_cache = @as(?*wizdns.cache.PacketCache, packet_cache),
        .response_cache = @as(?*wizdns.cache.ResponseCache, response_cache),
    };
    wizdns.query.response_commit.cacheOnly(dispatcher, response, .{
        .listener_name = "udp-main",
        .actual_query_packet = query,
        .actual_qtype = 1,
        .actual_qclass = 1,
        .target_upstream_name = "primary",
        .matched_rule_index = null,
        .packet_cache_key = "packet-key",
        .transport_profile = .datagram,
        .policy_epoch = wizdns.cache.policy_epoch.current(),
        .normalized_qname = "refresh.test",
        .request_id = "refresh",
        .original_name = "refresh.test",
        .original_qtype = 1,
        .write_mode = .response_only,
    });

    try std.testing.expectEqual(@as(usize, 0), packet_cache.stats().entries);
    try std.testing.expectEqual(@as(usize, 1), response_cache.stats().entries);
}

test "query.operation: response lookup preserves pending packet cache key" {
    const allocator = std.testing.allocator;
    const packet_cache = try wizdns.cache.PacketCache.init(allocator, cacheOptions(4, 1024 * 1024));
    defer packet_cache.deinit();
    const response_cache = try wizdns.cache.ResponseCache.init(allocator, cacheOptions(4, 1024 * 1024));
    defer response_cache.deinit();

    var server = upstreams.Server{ .name = "primary", .allocator = allocator, .resolver = undefined };
    var dispatcher = wizdns.query.Dispatcher{
        .upstream = .{ .server = &server },
        .packet_cache = packet_cache,
        .response_cache = response_cache,
        .refresh_queue = try wizdns.query.RefreshQueue.init(std.testing.io, allocator, 1, 1),
        .allocator = allocator,
    };
    defer dispatcher.refresh_queue.deinit();

    const query = try buildDnsQuery(allocator, 0x1234, "both-caches.test", 1);
    defer allocator.free(query);
    var ctx: u8 = 0;
    var first_op = operation.Operation.init();
    defer first_op.deinit();
    var first = try first_op.startForwardOnly(.{
        .dispatcher = &dispatcher,
        .target = .{ .server = &server },
        .query_packet = query,
        .request_id = [_]u8{ 'C', 'A', 'C', 'H', 'E', 'K', 'E', 'Y' },
        .listener_name = "udp-main",
        .allocator = allocator,
        .completion_ctx = &ctx,
        .completion_fn = ignoreCompletion,
    });
    defer first.deinit();
    const generation = switch (first) {
        .pending_upstream => |pending| pending.request.generation,
        else => return error.UnexpectedResult,
    };
    const response = try buildAResponse(allocator, query, 60);
    var completed = first_op.resumeUpstream(generation, .{
        .ok = .{ .body = ResponseBody.allocatorOwned(allocator, response), .effective_rcode = 0 },
    });
    defer completed.deinit();
    try std.testing.expect(std.meta.activeTag(completed) == .final_response);

    dispatcher.response_cache = null;
    var second_op = operation.Operation.init();
    defer second_op.deinit();
    var second = try second_op.startForwardOnly(.{
        .dispatcher = &dispatcher,
        .target = .{ .server = &server },
        .query_packet = query,
        .request_id = [_]u8{ 'C', 'A', 'C', 'H', 'E', 'H', 'I', 'T' },
        .listener_name = "udp-main",
        .allocator = allocator,
        .completion_ctx = &ctx,
        .completion_fn = ignoreCompletion,
    });
    defer second.deinit();
    try std.testing.expect(std.meta.activeTag(second) == .final_response);
}

test "query.operation: startForwardOnly after cancel drops" {
    var server: upstreams.Server = undefined;
    var ctx: u8 = 0;
    var op = operation.Operation.init();
    defer op.deinit();
    op.cancel();

    var result = try op.startForwardOnly(.{
        .target = .{ .server = &server },
        .query_packet = "\x00\x01",
        .request_id = [_]u8{ 'C', 'A', 'N', 'C', 'E', 'L', '0', '1' },
        .allocator = std.testing.allocator,
        .completion_ctx = &ctx,
        .completion_fn = ignoreCompletion,
    });
    defer result.deinit();

    try std.testing.expect(std.meta.activeTag(result) == .drop);
}

test "query.operation: cancel forwards to pending upstream operation once" {
    var op = operation.Operation.init();
    _ = try op.beginPending();

    var cancel_count: usize = 0;
    _ = op.publishUpstream(upstream_async.AsyncOperation.init(CancelCounter, .{
        .count = &cancel_count,
    }, CancelCounter.cancel));

    op.cancel();
    op.cancel();

    try std.testing.expectEqual(@as(usize, 1), cancel_count);
}

test "query.operation: prepared cancellation no longer accesses operation owner" {
    var op = operation.Operation.init();
    _ = try op.beginPending();

    var cancel_count: usize = 0;
    _ = op.publishUpstream(upstream_async.AsyncOperation.init(CancelCounter, .{
        .count = &cancel_count,
    }, CancelCounter.cancel));

    var cancel_data = op.prepareCancel().?;
    try std.testing.expect(op.prepareCancel() == null);
    try std.testing.expectEqual(@as(usize, 0), cancel_count);

    cancel_data.cancel();
    try std.testing.expectEqual(@as(usize, 1), cancel_count);
}

test "query.operation: publishes upstream cancellation to observer" {
    var op = operation.Operation.init();
    _ = try op.beginPending();

    var cancel_count: usize = 0;
    var publish_count: usize = 0;
    var sink = CancelPublicationCounter{ .count = &publish_count };
    op.setUpstreamCancelSink(.{ .ctx = &sink, .publish = CancelPublicationCounter.publish });
    _ = op.publishUpstream(upstream_async.AsyncOperation.init(CancelCounter, .{
        .count = &cancel_count,
    }, CancelCounter.cancel));

    try std.testing.expectEqual(@as(usize, 1), publish_count);
    try std.testing.expectEqual(@as(usize, 0), cancel_count);
}

test "query.operation: publishing upstream after cancel requests cancellation" {
    var op = operation.Operation.init();
    _ = try op.beginPending();
    op.cancel();

    var cancel_count: usize = 0;
    var upstream_op = upstream_async.AsyncOperation.init(CancelCounter, .{
        .count = &cancel_count,
    }, CancelCounter.cancel);
    try std.testing.expect(op.publishUpstream(upstream_op));
    upstream_op.cancel();

    try std.testing.expectEqual(@as(usize, 1), cancel_count);
}

test "query.operation: next pending does not cancel previous upstream handle" {
    var op = operation.Operation.init();
    const first_generation = try op.beginPending();

    var first_cancel_count: usize = 0;
    _ = op.publishUpstream(upstream_async.AsyncOperation.init(CancelCounter, .{
        .count = &first_cancel_count,
    }, CancelCounter.cancel));

    var first = operation.UpstreamCompletion{ .canceled = {} };
    try std.testing.expect(op.acceptCompletion(first_generation, &first));
    op.finishCompletion();

    _ = try op.beginPending();
    op.cancel();

    try std.testing.expectEqual(@as(usize, 0), first_cancel_count);
}

test "query.operation: cancel after completed does not cancel upstream handle" {
    var op = operation.Operation.init();
    const generation = try op.beginPending();

    var cancel_count: usize = 0;
    _ = op.publishUpstream(upstream_async.AsyncOperation.init(CancelCounter, .{
        .count = &cancel_count,
    }, CancelCounter.cancel));

    var completion = operation.UpstreamCompletion{ .canceled = {} };
    try std.testing.expect(op.acceptCompletion(generation, &completion));
    op.finishCompletion();
    op.cancel();

    try std.testing.expectEqual(@as(usize, 0), cancel_count);
    try std.testing.expect(!op.isCanceled());
}

test "query.operation: cancel during completion does not reenter upstream callback" {
    var op = operation.Operation.init();
    const generation = try op.beginPending();

    var cancel_count: usize = 0;
    _ = op.publishUpstream(upstream_async.AsyncOperation.init(CancelCounter, .{
        .count = &cancel_count,
    }, CancelCounter.cancel));

    var completion = operation.UpstreamCompletion{ .canceled = {} };
    try std.testing.expect(op.acceptCompletion(generation, &completion));
    try std.testing.expect(op.prepareCancel() == null);
    op.finishCompletion();

    try std.testing.expectEqual(@as(usize, 0), cancel_count);
    try std.testing.expect(op.isCanceled());
}

test "query.operation: one completion wins" {
    var op = operation.Operation.init();
    const generation = try op.beginPending();

    var first = operation.UpstreamCompletion{ .canceled = {} };
    try std.testing.expect(op.acceptCompletion(generation, &first));
    op.finishCompletion();

    var second = operation.UpstreamCompletion{ .canceled = {} };
    try std.testing.expect(!op.acceptCompletion(generation, &second));
}

test "query.operation: resumeUpstream moves success body into final response" {
    var op = operation.Operation.init();
    const generation = try op.beginPending();

    const bytes = try std.testing.allocator.dupe(u8, "dns-response");
    var result = op.resumeUpstream(generation, .{
        .ok = .{ .body = ResponseBody.allocatorOwned(std.testing.allocator, bytes), .effective_rcode = 0 },
    });
    defer result.deinit();

    switch (result) {
        .final_response => |*resp| try std.testing.expectEqualStrings("dns-response", resp.body.slice()),
        else => return error.UnexpectedResult,
    }

    op.cancel();
}

test "query.operation: resumeUpstream maps canceled completion to drop" {
    var op = operation.Operation.init();
    const generation = try op.beginPending();

    var result = op.resumeUpstream(generation, .canceled);
    defer result.deinit();

    try std.testing.expect(std.meta.activeTag(result) == .drop);
}

test "query.operation: resumeUpstream keeps upstream failure" {
    var op = operation.Operation.init();
    const generation = try op.beginPending();

    var result = op.resumeUpstream(generation, .{ .failed = error.UpstreamFailed });
    defer result.deinit();

    switch (result) {
        .failed => |err| try std.testing.expectEqual(error.UpstreamFailed, err),
        else => return error.UnexpectedResult,
    }
}

test "query.operation: resumeUpstream releases stale success body" {
    var op = operation.Operation.init();
    _ = try op.beginPending();

    const bytes = try std.testing.allocator.dupe(u8, "stale-response");
    var result = op.resumeUpstream(999, .{
        .ok = .{ .body = ResponseBody.allocatorOwned(std.testing.allocator, bytes), .effective_rcode = 0 },
    });
    defer result.deinit();

    try std.testing.expect(std.meta.activeTag(result) == .drop);
}
