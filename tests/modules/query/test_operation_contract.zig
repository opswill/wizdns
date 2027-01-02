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
const dns_helpers = @import("../../support/dns/dns_helpers.zig");
const buildDnsQuery = dns_helpers.buildDnsQuery;
const buildAResponse = dns_helpers.buildAResponse;
const cacheOptions = @import("../../support/cache_options.zig").make;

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
        .refresh_queue = try wizdns.query.RefreshQueue.init(std.testing.io, allocator, .{ .waiting = 1, .active = 1, .payload_bytes = 4096 }),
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

    const store = try wizdns.cache.packet_store.PacketStore.init(allocator, cacheOptions(4, 1024 * 1024));
    defer store.deinit();
    const query = try buildDnsQuery(allocator, 0x1234, "Metrics-Cache.Test", 1);
    defer allocator.free(query);
    const response = try buildAResponse(allocator, query, 60);
    defer allocator.free(response);
    var cache_server = upstreams.Server{ .name = "primary", .allocator = allocator, .resolver = undefined };
    var dispatcher = wizdns.query.Dispatcher{
        .upstream = .{ .server = &cache_server },
        .cache = store,
        .refresh_queue = try wizdns.query.RefreshQueue.init(std.testing.io, allocator, .{ .waiting = 1, .active = 1, .payload_bytes = 4096 }),
        .allocator = allocator,
    };
    defer dispatcher.refresh_queue.deinit();
    const key = try @import("../../support/cache_options.zig").key("udp-main", "primary", null, query, .datagram);
    try std.testing.expect(try store.store(key, response, 1, .{ .policy_epoch = wizdns.cache.policy_epoch.current() }));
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

    const trigger = (try store.lookup(key, query, wizdns.cache.policy_epoch.current(), allocator)).?;
    defer allocator.free(trigger.packet);
    try dispatcher.refresh_queue.put(.{ .cache_key = key, .query_packet = query, .policy_epoch = wizdns.cache.policy_epoch.current(), .generation = trigger.generation, .listener_name = "udp-main", .source_addr = null, .transport_profile = .datagram, .refresh_timeout_ms = 100 });
    var request = dispatcher.refresh_queue.get().?;
    defer dispatcher.refresh_queue.complete(&request);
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
        .refresh = &request,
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
    try std.testing.expect(request.outcome == .stored);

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

test "query.operation: cache refresh preserves original query and write intent" {
    const allocator = std.testing.allocator;
    var options = cacheOptions(4, 1024 * 1024);
    options.prefetch_threshold = 1;
    const store = try wizdns.cache.packet_store.PacketStore.init(allocator, options);
    defer store.deinit();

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
        .refresh_queue = try wizdns.query.RefreshQueue.init(std.testing.io, allocator, .{ .waiting = 2, .active = 1, .payload_bytes = 4096 }),
        .allocator = allocator,
    };
    defer dispatcher.refresh_queue.deinit();

    const query = try buildDnsQuery(allocator, 0x1234, "Cache-Hit.Test", 1);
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

    dispatcher.cache = store;
    const response = try buildAResponse(allocator, forwarded_query, 60);
    defer allocator.free(response);
    const key = try @import("../../support/cache_options.zig").key("udp-main", "primary", 0, forwarded_query, .datagram);
    try std.testing.expect(try store.store(key, response, 1, .{ .policy_epoch = wizdns.cache.policy_epoch.current() }));

    var op = operation.Operation.init();
    defer op.deinit();
    var input = operation.StartInput{
        .dispatcher = &dispatcher,
        .target = .{ .server = &server },
        .query_packet = query,
        .request_id = [_]u8{ 'C', 'A', 'C', 'H', 'E', 'H', 'I', 'T' },
        .listener_name = "udp-main",
        .allocator = allocator,
        .completion_ctx = &ctx,
        .completion_fn = ignoreCompletion,
    };
    var result = try op.startForwardOnly(input);
    defer result.deinit();
    try std.testing.expect(std.meta.activeTag(result) == .final_response);

    var refresh = dispatcher.refresh_queue.get() orelse return error.TestExpectedRefreshRequest;
    defer dispatcher.refresh_queue.complete(&refresh);
    try std.testing.expectEqual(wizdns.cache.policy_epoch.current(), refresh.policy_epoch);
    try std.testing.expectEqualSlices(u8, query, refresh.query_packet);

    // Keep the effective ECS and route identical to the warm entry.
    for ([_]bool{ false, true }) |reply| {
        const original = rules[0].request.?[0];
        var alternate = rules[0];
        alternate.request = &.{.{
            .match = original.match,
            .actions = &.{ original.actions[0], .{ .modify = .{ .set = .{ .cache = reply } } }, .{ .forward = .{ .upstream = "primary" } } },
        }};
        if (reply) alternate.response = &.{.{
            .match = .{ .rcode = &.{"SERVFAIL"} },
            .actions = &.{.{ .reply = .{ .rcode = "NOERROR" } }},
        }};
        var alternate_engine = try wizdns.rules.RuleEngine.init(&.{alternate}, null, allocator);
        defer alternate_engine.deinit();
        dispatcher.rules_engine = &alternate_engine;
        var probe = operation.Operation.init();
        defer probe.deinit();
        var step = try probe.startForwardOnly(input);
        defer step.deinit();
        if (reply) {
            try std.testing.expect(step == .final_response);
        } else {
            try std.testing.expect(step == .pending_upstream);
            try std.testing.expect(probe.pending_query.?.cache_context == null);
        }
    }
    try std.testing.expectEqual(1, store.stats().bypasses);

    dispatcher.rules_engine = null;
    input.refresh = &refresh;
    input.record_client_metrics = false;
    var replay = operation.Operation.init();
    defer replay.deinit();
    var skipped = try replay.startForwardOnly(input);
    defer skipped.deinit();
    try std.testing.expect(skipped == .drop);
    try std.testing.expect(replay.pending_query == null);
    try std.testing.expect(refresh.outcome == .superseded);
    const other = try @import("../../support/cache_options.zig").key("udp-main", "primary", null, query, .datagram);
    try std.testing.expect(try store.lookup(other, query, refresh.policy_epoch, allocator) == null);
    try std.testing.expectEqual(1, store.stats().entries);

    var no_store = rules[0];
    no_store.response = &.{.{
        .match = .{ .rcode = &.{"NOERROR"} },
        .actions = &.{ .{ .modify = .{ .set = .{ .cache = false } } }, .accept },
    }};
    var refresh_engine = try wizdns.rules.RuleEngine.init(&.{no_store}, null, allocator);
    defer refresh_engine.deinit();
    dispatcher.rules_engine = &refresh_engine;
    var active = operation.Operation.init();
    defer active.deinit();
    var pending = try active.startForwardOnly(input);
    defer pending.deinit();
    try std.testing.expect(pending == .pending_upstream);
    var final = active.resumeUpstream(pending.pending_upstream.request.generation, .{ .ok = .{
        .body = ResponseBody.borrowed(response),
        .effective_rcode = 0,
    } });
    defer final.deinit();
    try std.testing.expect(final == .final_response);
    try std.testing.expectEqual(.uncacheable, refresh.outcome);
    try std.testing.expectEqual(0, store.stats().entries);
}

test "query.operation: default route rebuilds keys after asynchronous completion" {
    const allocator = std.testing.allocator;
    const store = try wizdns.cache.packet_store.PacketStore.init(allocator, cacheOptions(4, 1024 * 1024));
    defer store.deinit();

    var server = upstreams.Server{ .name = "primary", .allocator = allocator, .resolver = undefined };
    var dispatcher = wizdns.query.Dispatcher{
        .upstream = .{ .server = &server },
        .cache = store,
        .refresh_queue = try wizdns.query.RefreshQueue.init(std.testing.io, allocator, .{ .waiting = 1, .active = 1, .payload_bytes = 4096 }),
        .allocator = allocator,
    };
    defer dispatcher.refresh_queue.deinit();

    const query = try buildDnsQuery(allocator, 0x1234, "one\\.cache.test", 1);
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
    // Overwrite the thread-local key before completion to catch borrowed scratch storage.
    _ = try @import("../../support/cache_options.zig").key("udp-main", "other", 1, query, .stream);
    const response = try buildAResponse(allocator, query, 60);
    var completed = first_op.resumeUpstream(generation, .{
        .ok = .{ .body = ResponseBody.allocatorOwned(allocator, response), .effective_rcode = 0 },
    });
    defer completed.deinit();
    try std.testing.expect(std.meta.activeTag(completed) == .final_response);

    try std.testing.expectEqual(1, store.stats().entries);
    const changed = try buildDnsQuery(allocator, 0x5678, "One\\.Cache.test", 1);
    defer allocator.free(changed);
    const ordinary = try buildDnsQuery(allocator, 0x5678, "One.Cache.test", 1);
    defer allocator.free(ordinary);
    {
        for ([_][]const u8{ changed, ordinary }, [_]bool{ true, false }) |request, hit| {
            var second_op = operation.Operation.init();
            defer second_op.deinit();
            var second = try second_op.startForwardOnly(.{
                .dispatcher = &dispatcher,
                .target = dispatcher.upstream,
                .query_packet = request,
                .request_id = "CACHEHIT".*,
                .listener_name = "udp-main",
                .allocator = allocator,
                .completion_ctx = &ctx,
                .completion_fn = ignoreCompletion,
            });
            defer second.deinit();
            if (!hit) {
                try std.testing.expect(second == .pending_upstream);
                continue;
            }
            try std.testing.expect(second == .final_response);
            const bytes = second.final_response.body.slice();
            try std.testing.expectEqualSlices(u8, request[0..2], bytes[0..2]);
            try std.testing.expectEqualSlices(u8, request[12..], bytes[12..request.len]);
        }
    }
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

test "query.operation: indexed forwarding rejects truncated completions before response policy" {
    const allocator = std.testing.allocator;
    var server = upstreams.Server{ .name = "primary", .allocator = allocator, .resolver = undefined };
    const upstream = upstreams.Upstream{ .server = &server };
    const actions = &[_]config_types.Action{.{ .forward = .{ .upstream = "primary" } }};
    var engine = try wizdns.rules.RuleEngine.init(&.{.{
        .name = "check-response",
        .request = &.{
            .{ .match = .{ .qtype = &.{"AAAA"} }, .actions = actions },
            .{ .match = .{ .qtype = &.{"A"} }, .actions = actions },
        },
        .response = &.{.{ .match = .{ .rcode = &.{"NOERROR"} }, .actions = &.{.{ .reject = .{ .drop = true } }} }},
    }}, null, allocator);
    defer engine.deinit();
    try std.testing.expectEqual(1, engine.predicates.forward_targets.items.len);
    var dispatcher = wizdns.query.Dispatcher{
        .upstream = upstream,
        .rules_engine = &engine,
        .resolved_forward_targets = &.{upstream},
        .refresh_queue = try wizdns.query.RefreshQueue.init(std.testing.io, allocator, .{ .waiting = 1, .active = 1, .payload_bytes = 4096 }),
        .allocator = allocator,
    };
    defer dispatcher.refresh_queue.deinit();
    var op = operation.Operation.init();
    defer op.deinit();
    var ctx: u8 = 0;
    const query = try buildDnsQuery(allocator, 0x1234, "example.test", 1);
    defer allocator.free(query);
    var step = try op.startForwardOnly(.{
        .dispatcher = &dispatcher,
        .target = upstream,
        .query_packet = query,
        .request_id = "SHORT001".*,
        .allocator = allocator,
        .completion_ctx = &ctx,
        .completion_fn = ignoreCompletion,
    });
    defer step.deinit();
    var result = op.resumeUpstream(step.pending_upstream.request.generation, .{ .ok = .{
        .body = ResponseBody.allocatorOwned(allocator, try allocator.dupe(u8, query[0..11])),
        .effective_rcode = 0,
    } });
    defer result.deinit();
    try std.testing.expect(result == .failed and result.failed == error.PacketTooShort);
}

test "query.operation: only response continuations count toward the limit of 128" {
    const a = std.testing.allocator;
    const next = &[_]config_types.Action{.{ .@"continue" = .{} }};
    const forward = &[_]config_types.Action{.{ .forward = .{ .upstream = "primary" } }};
    var names: [258][16]u8 = undefined;
    var rules: [258]config_types.Rule = undefined;
    for (&rules, 0..) |*rule, i| {
        rule.* = .{
            .name = try std.fmt.bufPrint(&names[i], "step-{d}", .{i}),
            .request = if (i < 129)
                &.{.{ .match = .{ .qtype = &.{"A"} }, .actions = next }}
            else
                &.{.{ .match = .{ .qtype = &.{"A"} }, .actions = forward }},
            .response = if (i < 129) null else &.{.{ .match = .{ .rcode = &.{"NOERROR"} }, .actions = next }},
        };
    }
    var engine = try wizdns.rules.RuleEngine.init(&rules, null, a);
    defer engine.deinit();
    var server = upstreams.Server{ .name = "primary", .allocator = a, .resolver = undefined };
    const upstream = upstreams.Upstream{ .server = &server };
    var dispatcher = wizdns.query.Dispatcher{
        .upstream = upstream,
        .rules_engine = &engine,
        .resolved_forward_targets = &.{upstream},
        .refresh_queue = try wizdns.query.RefreshQueue.init(std.testing.io, a, .{ .waiting = 1, .active = 1, .payload_bytes = 4096 }),
        .allocator = a,
    };
    defer dispatcher.refresh_queue.deinit();
    const query = try buildDnsQuery(a, 42, "continue.test", 1);
    defer a.free(query);
    const response = try buildAResponse(a, query, 60);
    defer a.free(response);
    var op = operation.Operation.init();
    defer op.deinit();
    var ctx: u8 = 0;
    var step = try op.startForwardOnly(.{
        .dispatcher = &dispatcher,
        .target = upstream,
        .query_packet = query,
        .request_id = "CONT0128".*,
        .allocator = a,
        .completion_ctx = &ctx,
        .completion_fn = ignoreCompletion,
    });
    defer step.deinit();
    for (0..129) |i| {
        try std.testing.expect(step == .pending_upstream);
        try std.testing.expectEqual(i, op.continue_count);
        try std.testing.expectEqual(129 + i, op.pending_query.?.matched_rule_index.?);
        step = op.resumeUpstream(step.pending_upstream.request.generation, .{ .ok = .{
            .body = ResponseBody.borrowed(response),
            .effective_rcode = 0,
        } });
    }
    try std.testing.expect(step == .failed and step.failed == error.TooManyContinueIterations);
}

test "query.operation: full and suffix distinguish literal dots" {
    const a = std.testing.allocator;
    const literal = [_]u8{ 0, 1, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0, 3, 'a', '.', 'b', 3, 'c', 'o', 'm', 0, 0, 1, 0, 1 };
    var ordinary = literal;
    ordinary[12] = 1;
    ordinary[14] = 1;
    var variant: [128]u8 = undefined;
    _ = try dns.query_variant.encode(&literal, .datagram, &variant);
    _ = try dns.query_variant.encode(&ordinary, .datagram, &variant);
    var server = upstreams.Server{ .name = "primary", .allocator = a, .resolver = undefined };
    var dispatcher = wizdns.query.Dispatcher{ .upstream = .{ .server = &server }, .allocator = a, .refresh_queue = try wizdns.query.RefreshQueue.init(std.testing.io, a, .{ .waiting = 1, .active = 1, .payload_bytes = 4096 }) };
    defer dispatcher.refresh_queue.deinit();
    const store = try wizdns.cache.packet_store.PacketStore.init(a, cacheOptions(4, 1024 * 1024));
    defer store.deinit();
    dispatcher.cache = store;
    for ([_]config_types.DomainMatcher{ .{ .full = &.{"a.b.com"} }, .{ .suffix = &.{"b.com"} } }) |matcher| {
        var engine = try wizdns.rules.RuleEngine.init(&.{.{ .name = "gate", .request = &.{.{ .match = .{ .qname = matcher }, .actions = &.{.{ .reject = .{ .drop = true } }} }} }}, null, a);
        defer engine.deinit();
        dispatcher.rules_engine = &engine;
        for ([_][]const u8{ &literal, &ordinary }, [_]bool{ false, true }) |q, should_drop| {
            var op = operation.Operation.init();
            defer op.deinit();
            var ctx: u8 = 0;
            var step = try op.startForwardOnly(.{ .dispatcher = &dispatcher, .target = dispatcher.upstream, .query_packet = q, .request_id = "REVIEW01".*, .allocator = a, .completion_ctx = &ctx, .completion_fn = ignoreCompletion });
            defer step.deinit();
            if (should_drop) {
                try std.testing.expect(step == .drop);
            } else {
                try std.testing.expect(step == .pending_upstream);
                try std.testing.expect(op.pending_query.?.cache_context != null);
            }
        }
    }
}
test "query.operation: owner and CNAME preserve label boundaries" {
    const a = std.testing.allocator;
    const head = [_]u8{ 0, 1, 0x81, 0x80, 0, 1, 0, 1, 0, 0, 0, 0, 1, 'x', 0, 0, 1, 0, 1 };
    const literal = [_]u8{ 3, 'a', '.', 'b', 3, 'c', 'o', 'm', 0 };
    const rr = head ++ literal ++ [_]u8{ 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 1, 2, 3, 4 };
    const cname = head ++ [_]u8{ 192, 12, 0, 5, 0, 1, 0, 0, 0, 60, 0, 9 } ++ literal;
    for ([_]config_types.ResponseMatch{ .{ .answer = .{ .name = .{ .full = &.{"a.b.com"} } } }, .{ .answer = .{ .rdata = .{ .domain = .{ .suffix = &.{"b.com"} } } } } }, [_][]const u8{ &rr, &cname }) |m, resp| {
        var engine = try wizdns.rules.RuleEngine.init(&.{.{ .name = "rr", .response = &.{.{ .match = m, .actions = &.{.{ .reject = .{ .drop = true } }} }} }}, null, a);
        defer engine.deinit();
        try dns.response_validation.validateResponse(resp);
        const result = try engine.evaluateResponse(resp, try dns.parseHeader(resp), null, null, 0, a);
        defer result.deinit(a);
        try std.testing.expect(result.action == null);
        const info = try dns.response_validation.inspect(resp, null);
        const checked = try engine.evaluateResponseWithLayout(resp, try dns.parseHeader(resp), null, null, 0, a, info.layout);
        defer checked.deinit(a);
        try std.testing.expect(checked.action == null);
    }
}

test "query.operation: EDNS fields and UDP size need no allocation even with unrelated ECS edits" {
    const a = std.testing.allocator;
    var server = upstreams.Server{ .name = "primary", .allocator = a, .resolver = undefined };
    const rules = [_]config_types.Rule{
        .{ .name = "gate", .request = &.{.{ .match = .{ .exists = .{ .edns = .{ .fields = .{ .padding = true, .cookie = false } } } }, .actions = &.{.{ .reject = .{ .drop = true } }} }} },
        .{ .name = "edit", .request = &.{.{ .match = .{ .qtype = &.{"A"} }, .actions = &.{ .{ .modify = .{ .set = .{ .edns = .{ .ecs = "192.0.2.0/24" } } } }, .{ .reject = .{ .drop = true } } } }} },
    };
    var engine = try wizdns.rules.RuleEngine.init(&rules, null, a);
    defer engine.deinit();
    var dispatcher = wizdns.query.Dispatcher{ .upstream = .{ .server = &server }, .allocator = a, .rules_engine = &engine, .refresh_queue = try wizdns.query.RefreshQueue.init(std.testing.io, a, .{ .waiting = 1, .active = 1, .payload_bytes = 4096 }) };
    defer dispatcher.refresh_queue.deinit();
    const q = [_]u8{ 0, 1, 1, 0, 0, 1, 0, 0, 0, 0, 0, 1, 1, 'x', 0, 0, 1, 0, 1, 0, 0, 41, 4, 208, 0, 0, 0, 0, 0, 5, 0, 12, 0, 1, 0 };
    var fail = std.testing.FailingAllocator.init(a, .{ .fail_index = 0 });
    var op = operation.Operation.init();
    defer op.deinit();
    var udp_size: u16 = 0;
    var step = try op.startForwardOnly(.{ .dispatcher = &dispatcher, .target = dispatcher.upstream, .query_packet = &q, .request_id = "EDNSZERO".*, .allocator = fail.allocator(), .completion_ctx = &dispatcher, .completion_fn = ignoreCompletion, .udp_payload_size = &udp_size });
    defer step.deinit();
    try std.testing.expect(step == .drop and !fail.has_induced_failure);
    try std.testing.expectEqual(@as(u16, 1232), udp_size);
}

test "query.operation: time decisions precede a warm default route and policy changes fence commits" {
    const a = std.testing.allocator;
    var server = upstreams.Server{ .name = "main", .allocator = a, .resolver = undefined };
    const store = try wizdns.cache.packet_store.PacketStore.init(a, cacheOptions(4, 1024 * 1024));
    defer store.deinit();
    var range = config_types.TimeRange{ .start_minutes = 0, .end_minutes = 1439, .timezone = .{ .fixed = 0 } };
    const rule = config_types.Rule{ .name = "schedule", .request = &.{.{
        .match = .{ .time_range = (&range)[0..1] },
        .actions = &.{.{ .reject = .{ .drop = true } }},
    }} };
    var engine = try wizdns.rules.RuleEngine.init(&.{rule}, null, a);
    defer engine.deinit();
    var dispatcher = wizdns.query.Dispatcher{
        .upstream = .{ .server = &server },
        .allocator = a,
        .cache = store,
        .rules_engine = &engine,
        .refresh_queue = try wizdns.query.RefreshQueue.init(std.testing.io, a, .{}),
    };
    defer dispatcher.refresh_queue.deinit();
    const packet = try buildDnsQuery(a, 1, "schedule.test", 1);
    defer a.free(packet);
    const answer = try buildAResponse(a, packet, 60);
    defer a.free(answer);
    var ctx: u8 = 0;
    const input = operation.StartInput{
        .dispatcher = &dispatcher,
        .target = dispatcher.upstream,
        .query_packet = packet,
        .request_id = "SCHEDULE".*,
        .allocator = a,
        .completion_ctx = &ctx,
        .completion_fn = ignoreCompletion,
    };
    // The compiled time transition borrows this range. Move the window without changing wall time.
    for (0..5) |i| {
        range.date_range = if (i == 3) null else .{ .start_date = 19700101, .end_date = 19700101 };
        var op = operation.Operation.init();
        defer op.deinit();
        var step = try op.startForwardOnly(input);
        defer step.deinit();
        if (i < 2) {
            try std.testing.expect(step == .pending_upstream);
            if (i == 0) _ = wizdns.cache.policy_epoch.bump();
            var result = op.resumeUpstream(step.pending_upstream.request.generation, .{ .ok = .{
                .body = ResponseBody.borrowed(answer),
                .effective_rcode = 0,
            } });
            defer result.deinit();
            try std.testing.expect(result == .final_response);
            try std.testing.expectEqual(i, store.stats().entries);
        } else if (i == 3) {
            try std.testing.expect(step == .drop);
        } else {
            try std.testing.expect(step == .final_response);
        }
    }
    try std.testing.expectEqual(2, store.stats().hits);
    try std.testing.expectEqual(2, store.stats().misses);
}
