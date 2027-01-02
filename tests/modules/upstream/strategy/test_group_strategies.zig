// Repeated upstream group strategy tests.

const std = @import("std");
const fixtures = @import("../../support/upstream_fixtures.zig");
const upstream_blocking = @import("../../../support/dns/upstream_blocking.zig");

const upstreams = fixtures.upstreams;
const dns = fixtures.dns;
const async_driver_mod = fixtures.async_driver_mod;

test "upstream.group: round_robin remains evenly distributed over repeated samples" {
    const allocator = std.testing.allocator;

    var h1 = fixtures.FakeAsyncDriver{ .mode = .ok, .rcode = 1 };
    var h2 = fixtures.FakeAsyncDriver{ .mode = .ok, .rcode = 2 };
    var hs1 = [_]async_driver_mod.AsyncDriver{h1.asDriver()};
    var hs2 = [_]async_driver_mod.AsyncDriver{h2.asDriver()};
    var s1 = fixtures.makeServer("rr-a", allocator, hs1[0..]);
    defer s1.deinit();
    var s2 = fixtures.makeServer("rr-b", allocator, hs2[0..]);
    defer s2.deinit();

    const members = [_]upstreams.Upstream{ .{ .server = &s1 }, .{ .server = &s2 } };
    var group = try upstreams.Group.init(std.testing.io, "rr", allocator, members[0..], .round_robin);
    defer group.deinit();

    const query = try fixtures.buildDnsQuery(allocator, 0x5001, "round-robin.slow.test", 1);
    defer allocator.free(query);

    var counts = [_]usize{ 0, 0 };
    for (0..64) |idx| {
        const request_id = try allocator.print("rr-{d}", .{idx});
        defer allocator.free(request_id);
        const resp = try upstream_blocking.queryBlocking(&group, "round-robin.slow.test", 1, query, request_id);
        defer {
            var owned_response = resp;
            owned_response.deinit();
        }
        const hdr = try dns.parseHeader(resp.body.slice());
        switch (hdr.rcode) {
            1 => counts[0] += 1,
            2 => counts[1] += 1,
            else => return error.UnexpectedRcode,
        }
    }

    try std.testing.expectEqual(@as(usize, 32), counts[0]);
    try std.testing.expectEqual(@as(usize, 32), counts[1]);
}

test "upstream.group: failover keeps converging to healthy member and qname_hash stays stable" {
    const allocator = std.testing.allocator;

    var fail = fixtures.FakeAsyncDriver{ .mode = .fail };
    var ok = fixtures.FakeAsyncDriver{ .mode = .ok, .rcode = 5 };
    var fail_drivers = [_]async_driver_mod.AsyncDriver{fail.asDriver()};
    var ok_drivers = [_]async_driver_mod.AsyncDriver{ok.asDriver()};
    var s1 = fixtures.makeServer("fo-a", allocator, fail_drivers[0..]);
    defer s1.deinit();
    var s2 = fixtures.makeServer("fo-b", allocator, ok_drivers[0..]);
    defer s2.deinit();

    const failover_members = [_]upstreams.Upstream{ .{ .server = &s1 }, .{ .server = &s2 } };
    var failover = try upstreams.Group.init(std.testing.io, "fo", allocator, failover_members[0..], .failover);
    defer failover.deinit();

    const failover_query = try fixtures.buildDnsQuery(allocator, 0x5002, "failover.slow.test", 1);
    defer allocator.free(failover_query);

    for (0..24) |idx| {
        const request_id = try allocator.print("fo-{d}", .{idx});
        defer allocator.free(request_id);
        const resp = try upstream_blocking.queryBlocking(&failover, "failover.slow.test", 1, failover_query, request_id);
        defer {
            var owned_response = resp;
            owned_response.deinit();
        }
        try std.testing.expectEqual(@as(u4, 5), try fixtures.parseRcode(resp.body.slice()));
    }
    try std.testing.expectEqual(@as(usize, 24), fail.submit_count);
    try std.testing.expectEqual(@as(usize, 24), ok.submit_count);

    var h1 = fixtures.FakeAsyncDriver{ .mode = .ok, .rcode = 7 };
    var h2 = fixtures.FakeAsyncDriver{ .mode = .ok, .rcode = 8 };
    var hs1 = [_]async_driver_mod.AsyncDriver{h1.asDriver()};
    var hs2 = [_]async_driver_mod.AsyncDriver{h2.asDriver()};
    var sh1 = fixtures.makeServer("hash-a", allocator, hs1[0..]);
    defer sh1.deinit();
    var sh2 = fixtures.makeServer("hash-b", allocator, hs2[0..]);
    defer sh2.deinit();

    const hash_members = [_]upstreams.Upstream{ .{ .server = &sh1 }, .{ .server = &sh2 } };
    var qname_hash = try upstreams.Group.init(std.testing.io, "hash", allocator, hash_members[0..], .qname_hash);
    defer qname_hash.deinit();

    var seen = [_]bool{ false, false };
    for (0..40) |idx| {
        var domain_buf: [96]u8 = undefined;
        const domain = try std.mem.print(&domain_buf, "hash-{d}.slow.test", .{idx});
        const query = try fixtures.buildDnsQuery(allocator, @intCast(0x5100 + idx), domain, 1);
        defer allocator.free(query);

        const first = try upstream_blocking.queryBlocking(&qname_hash, domain, 1, query, "hash-a");
        defer {
            var owned_response = first;
            owned_response.deinit();
        }
        const second = try upstream_blocking.queryBlocking(&qname_hash, domain, 1, query, "hash-b");
        defer {
            var owned_response = second;
            owned_response.deinit();
        }

        const first_rcode = try fixtures.parseRcode(first.body.slice());
        const second_rcode = try fixtures.parseRcode(second.body.slice());
        try std.testing.expectEqual(first_rcode, second_rcode);
        switch (first_rcode) {
            7 => seen[0] = true,
            8 => seen[1] = true,
            else => return error.UnexpectedRcode,
        }
    }

    try std.testing.expect(seen[0]);
    try std.testing.expect(seen[1]);
}

test "upstream.group: random distribution stays loose but non-degenerate" {
    const allocator = std.testing.allocator;

    var h1 = fixtures.FakeAsyncDriver{ .mode = .ok, .rcode = 10 };
    var h2 = fixtures.FakeAsyncDriver{ .mode = .ok, .rcode = 11 };
    var hs1 = [_]async_driver_mod.AsyncDriver{h1.asDriver()};
    var hs2 = [_]async_driver_mod.AsyncDriver{h2.asDriver()};
    var s1 = fixtures.makeServer("rand-a", allocator, hs1[0..]);
    defer s1.deinit();
    var s2 = fixtures.makeServer("rand-b", allocator, hs2[0..]);
    defer s2.deinit();

    const members = [_]upstreams.Upstream{ .{ .server = &s1 }, .{ .server = &s2 } };
    var group = try upstreams.Group.init(std.testing.io, "rand", allocator, members[0..], .random);
    defer group.deinit();

    const query = try fixtures.buildDnsQuery(allocator, 0x5200, "random.slow.test", 1);
    defer allocator.free(query);

    var counts = [_]usize{ 0, 0 };
    for (0..128) |idx| {
        const request_id = try allocator.print("rand-{d}", .{idx});
        defer allocator.free(request_id);
        const resp = try upstream_blocking.queryBlocking(&group, "random.slow.test", 1, query, request_id);
        defer {
            var owned_response = resp;
            owned_response.deinit();
        }
        switch (try fixtures.parseRcode(resp.body.slice())) {
            10 => counts[0] += 1,
            11 => counts[1] += 1,
            else => return error.UnexpectedRcode,
        }
    }

    // Allow sampling variance in the probabilistic strategy.
    try std.testing.expect(counts[0] > 20);
    try std.testing.expect(counts[1] > 20);
    try std.testing.expect(counts[0] < 108);
    try std.testing.expect(counts[1] < 108);
}

test "upstream.group: race adaptive_score and least_inflight keep selecting preferred member" {
    const allocator = std.testing.allocator;

    var race_slow = fixtures.FakeAsyncDriver{ .mode = .ok, .rcode = 12, .delay_ns = 20 * std.time.ns_per_ms };
    var race_fast = fixtures.FakeAsyncDriver{ .mode = .ok, .rcode = 13 };
    var race_drivers_a = [_]async_driver_mod.AsyncDriver{race_slow.asDriver()};
    var race_drivers_b = [_]async_driver_mod.AsyncDriver{race_fast.asDriver()};
    var race_s1 = fixtures.makeServer("race-slow", allocator, race_drivers_a[0..]);
    defer race_s1.deinit();
    var race_s2 = fixtures.makeServer("race-fast", allocator, race_drivers_b[0..]);
    defer race_s2.deinit();
    race_s1.resolver.query_limit = 256;
    race_s2.resolver.query_limit = 256;

    const race_members = [_]upstreams.Upstream{ .{ .server = &race_s1 }, .{ .server = &race_s2 } };
    var race = try upstreams.Group.init(std.testing.io, "race", allocator, race_members[0..], .race);
    defer race.deinit();

    const race_query = try fixtures.buildDnsQuery(allocator, 0x5300, "race.slow.test", 1);
    defer allocator.free(race_query);
    for (0..16) |idx| {
        const request_id = try allocator.print("race-{d}", .{idx});
        defer allocator.free(request_id);
        const resp = try upstream_blocking.queryBlocking(&race, "race.slow.test", 1, race_query, request_id);
        defer {
            var owned_response = resp;
            owned_response.deinit();
        }
        try std.testing.expectEqual(@as(u4, 13), try fixtures.parseRcode(resp.body.slice()));
    }

    var li_a = fixtures.FakeAsyncDriver{ .mode = .ok, .rcode = 14 };
    var li_b = fixtures.FakeAsyncDriver{ .mode = .ok, .rcode = 15 };
    var li_drivers_a = [_]async_driver_mod.AsyncDriver{li_a.asDriver()};
    var li_drivers_b = [_]async_driver_mod.AsyncDriver{li_b.asDriver()};
    var li_s1 = fixtures.makeServer("li-a", allocator, li_drivers_a[0..]);
    defer li_s1.deinit();
    var li_s2 = fixtures.makeServer("li-b", allocator, li_drivers_b[0..]);
    defer li_s2.deinit();

    const li_members = [_]upstreams.Upstream{ .{ .server = &li_s1 }, .{ .server = &li_s2 } };
    var least_inflight = try upstreams.Group.init(std.testing.io, "least", allocator, li_members[0..], .least_inflight);
    defer least_inflight.deinit();
    least_inflight.strategy_ctx.least_inflight.active_requests[0].value.store(8, .release);
    least_inflight.strategy_ctx.least_inflight.active_requests[1].value.store(0, .release);

    const li_query = try fixtures.buildDnsQuery(allocator, 0x5301, "least.slow.test", 1);
    defer allocator.free(li_query);
    for (0..16) |idx| {
        const request_id = try allocator.print("li-{d}", .{idx});
        defer allocator.free(request_id);
        const resp = try upstream_blocking.queryBlocking(&least_inflight, "least.slow.test", 1, li_query, request_id);
        defer {
            var owned_response = resp;
            owned_response.deinit();
        }
        try std.testing.expectEqual(@as(u4, 15), try fixtures.parseRcode(resp.body.slice()));
    }

    var ad_a = fixtures.FakeAsyncDriver{ .mode = .ok, .rcode = 4 };
    var ad_b = fixtures.FakeAsyncDriver{ .mode = .ok, .rcode = 5 };
    var ad_drivers_a = [_]async_driver_mod.AsyncDriver{ad_a.asDriver()};
    var ad_drivers_b = [_]async_driver_mod.AsyncDriver{ad_b.asDriver()};
    var ad_s1 = fixtures.makeServer("ad-a", allocator, ad_drivers_a[0..]);
    defer ad_s1.deinit();
    var ad_s2 = fixtures.makeServer("ad-b", allocator, ad_drivers_b[0..]);
    defer ad_s2.deinit();

    const ad_members = [_]upstreams.Upstream{ .{ .server = &ad_s1 }, .{ .server = &ad_s2 } };
    var adaptive = try upstreams.Group.init(std.testing.io, "adaptive", allocator, ad_members[0..], .adaptive_score);
    defer adaptive.deinit();

    adaptive.strategy_ctx.adaptive_score.stats[0].total_queries.store(100, .release);
    adaptive.strategy_ctx.adaptive_score.stats[0].successful_queries.store(100, .release);
    adaptive.strategy_ctx.adaptive_score.stats[0].ewma_latency_x1024.store(512_000, .release);
    adaptive.strategy_ctx.adaptive_score.stats[0].total_penalty_ms.store(0, .release);
    adaptive.strategy_ctx.adaptive_score.stats[1].total_queries.store(100, .release);
    adaptive.strategy_ctx.adaptive_score.stats[1].successful_queries.store(100, .release);
    adaptive.strategy_ctx.adaptive_score.stats[1].ewma_latency_x1024.store(10_240, .release);
    adaptive.strategy_ctx.adaptive_score.stats[1].total_penalty_ms.store(0, .release);

    const adaptive_query = try fixtures.buildDnsQuery(allocator, 0x5302, "adaptive.slow.test", 1);
    defer allocator.free(adaptive_query);
    for (0..16) |idx| {
        const request_id = try allocator.print("adaptive-{d}", .{idx});
        defer allocator.free(request_id);
        const resp = try upstream_blocking.queryBlocking(&adaptive, "adaptive.slow.test", 1, adaptive_query, request_id);
        defer {
            var owned_response = resp;
            owned_response.deinit();
        }
        try std.testing.expectEqual(@as(u4, 5), try fixtures.parseRcode(resp.body.slice()));
    }
}
