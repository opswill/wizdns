// Upstream group basic tests.

const std = @import("std");
const wizdns = @import("wizdns");

const upstreams = wizdns.upstream;
const dns = wizdns.wire.dns;
const compat_time = wizdns.platform.compat.time;

const buildDnsQuery = @import("../../../support/dns/dns_helpers.zig").buildDnsQuery;
const upstream_blocking = @import("../../../support/dns/upstream_blocking.zig");

const async_driver_mod = wizdns.internals.outbound.dns_client.async_driver;

test "upstreams.group: every strategy rejects nested members before allocation" {
    var nested: upstreams.Group = undefined;
    const members = [_]upstreams.Upstream{ .{ .group = &nested }, .{ .group = &nested } };
    inline for (std.meta.tags(upstreams.Strategy)) |strategy| {
        var failing = std.testing.FailingAllocator.init(std.testing.allocator, .{ .fail_index = 0 });
        try std.testing.expectError(error.NestedGroupUnsupported, upstreams.Group.init(std.testing.io, "nested", failing.allocator(), &members, strategy));
        try std.testing.expect(!failing.has_induced_failure);
    }
}

const FakeAsyncDriver = @import("../../support/slow_fixtures.zig").FakeAsyncDriver;

/// The caller must keep the driver array alive.
fn makeServer(name: []const u8, allocator: std.mem.Allocator, driver_arr: []async_driver_mod.AsyncDriver) upstreams.Server {
    return .{
        .name = name,
        .allocator = allocator,
        .resolver = .{
            .workers = 1,
            .name = name,
            .allocator = allocator,
            .async_drivers = driver_arr,
            .owns_async_drivers = false,
            .query_limit = driver_arr.len,
            .protocol_type = .udp,
        },
    };
}

const AsyncCapture = struct {
    done: std.Io.Event = .unset,
    err: ?anyerror = null,
    body: upstreams.async_operation.ResponseBody = .empty,

    fn complete(ctx: *anyopaque, _: u64, completion: upstreams.async_operation.UpstreamCompletion) void {
        const self: *AsyncCapture = @ptrCast(@alignCast(ctx));
        var owned = completion;
        defer owned.deinit();
        switch (owned) {
            .ok => |*ok| self.body = upstreams.async_operation.ResponseBody.moveFrom(&ok.body),
            .failed, .rejected => |err| self.err = err,
            .canceled => self.err = error.Canceled,
        }
        self.done.set(std.testing.io);
    }

    fn wait(self: *AsyncCapture, op: *upstreams.async_operation.AsyncOperation) !void {
        self.done.waitTimeout(std.testing.io, .{ .duration = .{ .raw = .fromSeconds(1), .clock = .awake } }) catch |err| {
            op.cancel();
            return err;
        };
    }

    fn deinit(self: *AsyncCapture) void {
        self.body.deinit();
    }
};

test "upstreams.strategy/group: round_robin alternates members" {
    const allocator = std.testing.allocator;

    var h1 = FakeAsyncDriver{ .mode = .ok, .rcode = 2 };
    var h2 = FakeAsyncDriver{ .mode = .ok, .rcode = 5 };
    var hs1 = [_]async_driver_mod.AsyncDriver{h1.asDriver()};
    var hs2 = [_]async_driver_mod.AsyncDriver{h2.asDriver()};

    var s1 = makeServer("s1", allocator, hs1[0..]);
    defer s1.deinit();
    var s2 = makeServer("s2", allocator, hs2[0..]);
    defer s2.deinit();

    const members = [_]upstreams.Upstream{ .{ .server = &s1 }, .{ .server = &s2 } };

    var g = try upstreams.Group.init(std.testing.io, "g", allocator, members[0..], .round_robin);
    defer g.deinit();

    const q = try buildDnsQuery(allocator, 0x1234, "rr.unit.test", 1);
    defer allocator.free(q);

    const r1 = try upstream_blocking.queryBlocking(&g, "rr.unit.test", 1, q, "t1", null);
    defer {
        var owned_response = r1;
        owned_response.deinit();
    }
    const h_r1 = try dns.parseHeader(r1.body.slice());

    const r2 = try upstream_blocking.queryBlocking(&g, "rr.unit.test", 1, q, "t2", null);
    defer {
        var owned_response = r2;
        owned_response.deinit();
    }
    const h_r2 = try dns.parseHeader(r2.body.slice());

    try std.testing.expectEqual(@as(u4, 2), h_r1.rcode);
    try std.testing.expectEqual(@as(u4, 5), h_r2.rcode);

    const snapshot = try g.snapshotMetrics(allocator);
    defer allocator.free(snapshot.members);
    try std.testing.expectEqual(@as(u64, 1), snapshot.members[0].selected_total);
    try std.testing.expectEqual(@as(u64, 1), snapshot.members[1].selected_total);
}

test "upstreams.strategy/group: failover skips failed member" {
    const allocator = std.testing.allocator;

    var h1 = FakeAsyncDriver{ .mode = .fail, .rcode = 0 };
    var h2 = FakeAsyncDriver{ .mode = .ok, .rcode = 3 };
    var hs1 = [_]async_driver_mod.AsyncDriver{h1.asDriver()};
    var hs2 = [_]async_driver_mod.AsyncDriver{h2.asDriver()};

    var s1 = makeServer("s1", allocator, hs1[0..]);
    defer s1.deinit();
    var s2 = makeServer("s2", allocator, hs2[0..]);
    defer s2.deinit();

    const members = [_]upstreams.Upstream{ .{ .server = &s1 }, .{ .server = &s2 } };

    var g = try upstreams.Group.init(std.testing.io, "g", allocator, members[0..], .failover);
    defer g.deinit();

    const q = try buildDnsQuery(allocator, 0x2345, "fo.unit.test", 1);
    defer allocator.free(q);

    const resp = try upstream_blocking.queryBlocking(&g, "fo.unit.test", 1, q, "t3", null);
    defer {
        var owned_response = resp;
        owned_response.deinit();
    }

    const hdr = try dns.parseHeader(resp.body.slice());
    try std.testing.expectEqual(@as(u4, 3), hdr.rcode);
}

test "upstreams.strategy/group: failover stops on canceled request" {
    const allocator = std.testing.allocator;

    var h1 = FakeAsyncDriver{ .mode = .ok, .rcode = 2, .delay_ns = 200 * std.time.ns_per_ms };
    var h2 = FakeAsyncDriver{ .mode = .ok, .rcode = 3 };
    var hs1 = [_]async_driver_mod.AsyncDriver{h1.asDriver()};
    var hs2 = [_]async_driver_mod.AsyncDriver{h2.asDriver()};

    var s1 = makeServer("s1", allocator, hs1[0..]);
    defer s1.deinit();
    var s2 = makeServer("s2", allocator, hs2[0..]);
    defer s2.deinit();

    const members = [_]upstreams.Upstream{ .{ .server = &s1 }, .{ .server = &s2 } };

    var g = try upstreams.Group.init(std.testing.io, "g", allocator, members[0..], .failover);
    defer g.deinit();

    const q = try buildDnsQuery(allocator, 0x2346, "fo-cancel.unit.test", 1);
    defer allocator.free(q);

    var ctx = AsyncCapture{};
    defer ctx.deinit();
    upstream_blocking.prepare(&g) catch |err| switch (err) {
        error.Stopping, error.Interrupted => {},
        else => return err,
    };
    var op = try g.submitAsync(.{
        .name = "fo-cancel.unit.test",
        .qtype = 1,
        .query_packet = q,
        .request_id = [_]u8{ 'F', 'O', 'C', 'A', 'N', 'C', 'E', 'L' },
        .generation = 1,
        .completion_ctx = &ctx,
        .completion_fn = AsyncCapture.complete,
    });
    op.cancel();
    try ctx.wait(&op);
    try std.testing.expectEqual(@as(?anyerror, error.Canceled), ctx.err);

    const snapshot = try g.snapshotMetrics(allocator);
    defer allocator.free(snapshot.members);
    try std.testing.expectEqual(@as(u64, 1), snapshot.members[0].selected_total);
    try std.testing.expectEqual(@as(u64, 0), snapshot.members[1].selected_total);
}

test "upstreams.strategy/group: qname_hash selects same member for same domain" {
    const allocator = std.testing.allocator;

    var h1 = FakeAsyncDriver{ .mode = .ok, .rcode = 1 };
    var h2 = FakeAsyncDriver{ .mode = .ok, .rcode = 4 };
    var hs1 = [_]async_driver_mod.AsyncDriver{h1.asDriver()};
    var hs2 = [_]async_driver_mod.AsyncDriver{h2.asDriver()};

    var s1 = makeServer("s1", allocator, hs1[0..]);
    defer s1.deinit();
    var s2 = makeServer("s2", allocator, hs2[0..]);
    defer s2.deinit();

    const members = [_]upstreams.Upstream{ .{ .server = &s1 }, .{ .server = &s2 } };

    var g = try upstreams.Group.init(std.testing.io, "g", allocator, members[0..], .qname_hash);
    defer g.deinit();

    const qname = "qname-hash.unit.test";
    const q = try buildDnsQuery(allocator, 0x3001, qname, 1);
    defer allocator.free(q);

    const r1 = try upstream_blocking.queryBlocking(&g, qname, 1, q, "t5", null);
    defer {
        var owned_response = r1;
        owned_response.deinit();
    }
    const h_r1 = try dns.parseHeader(r1.body.slice());

    const r2 = try upstream_blocking.queryBlocking(&g, qname, 1, q, "t6", null);
    defer {
        var owned_response = r2;
        owned_response.deinit();
    }
    const h_r2 = try dns.parseHeader(r2.body.slice());

    try std.testing.expectEqual(h_r1.rcode, h_r2.rcode);
}

test "upstreams.strategy/group: qname_hash normalizes case and trailing dot" {
    const allocator = std.testing.allocator;

    var h1 = FakeAsyncDriver{ .mode = .ok, .rcode = 1 };
    var h2 = FakeAsyncDriver{ .mode = .ok, .rcode = 2 };
    var h3 = FakeAsyncDriver{ .mode = .ok, .rcode = 3 };
    var h4 = FakeAsyncDriver{ .mode = .ok, .rcode = 4 };
    var hs1 = [_]async_driver_mod.AsyncDriver{h1.asDriver()};
    var hs2 = [_]async_driver_mod.AsyncDriver{h2.asDriver()};
    var hs3 = [_]async_driver_mod.AsyncDriver{h3.asDriver()};
    var hs4 = [_]async_driver_mod.AsyncDriver{h4.asDriver()};

    var s1 = makeServer("s1", allocator, hs1[0..]);
    defer s1.deinit();
    var s2 = makeServer("s2", allocator, hs2[0..]);
    defer s2.deinit();
    var s3 = makeServer("s3", allocator, hs3[0..]);
    defer s3.deinit();
    var s4 = makeServer("s4", allocator, hs4[0..]);
    defer s4.deinit();

    const members = [_]upstreams.Upstream{ .{ .server = &s1 }, .{ .server = &s2 }, .{ .server = &s3 }, .{ .server = &s4 } };
    var g = try upstreams.Group.init(std.testing.io, "g", allocator, members[0..], .qname_hash);
    defer g.deinit();

    const lower = "qname-hash-normalized.unit.test";
    const mixed = "QName-Hash-Normalized.Unit.Test.";
    const q1 = try buildDnsQuery(allocator, 0x3004, lower, 1);
    defer allocator.free(q1);
    const q2 = try buildDnsQuery(allocator, 0x3005, mixed, 1);
    defer allocator.free(q2);

    const r1 = try upstream_blocking.queryBlocking(&g, lower, 1, q1, "t5a", null);
    defer {
        var owned_response = r1;
        owned_response.deinit();
    }
    const r2 = try upstream_blocking.queryBlocking(&g, mixed, 1, q2, "t5b", null);
    defer {
        var owned_response = r2;
        owned_response.deinit();
    }

    try std.testing.expectEqual((try dns.parseHeader(r1.body.slice())).rcode, (try dns.parseHeader(r2.body.slice())).rcode);
}

test "upstreams.strategy/group: least_inflight picks lowest counter" {
    const allocator = std.testing.allocator;

    var h1 = FakeAsyncDriver{ .mode = .ok, .rcode = 7 };
    var h2 = FakeAsyncDriver{ .mode = .ok, .rcode = 9 };
    var hs1 = [_]async_driver_mod.AsyncDriver{h1.asDriver()};
    var hs2 = [_]async_driver_mod.AsyncDriver{h2.asDriver()};

    var s1 = makeServer("s1", allocator, hs1[0..]);
    defer s1.deinit();
    var s2 = makeServer("s2", allocator, hs2[0..]);
    defer s2.deinit();

    const members = [_]upstreams.Upstream{ .{ .server = &s1 }, .{ .server = &s2 } };

    var g = try upstreams.Group.init(std.testing.io, "g", allocator, members[0..], .least_inflight);
    defer g.deinit();

    g.strategy_ctx.least_inflight.active_requests[0].value.store(5, .release);
    g.strategy_ctx.least_inflight.active_requests[1].value.store(0, .release);

    const qname = "least-inflight.unit.test";
    const q = try buildDnsQuery(allocator, 0x3002, qname, 1);
    defer allocator.free(q);

    const resp = try upstream_blocking.queryBlocking(&g, qname, 1, q, "t7", null);
    defer {
        var owned_response = resp;
        owned_response.deinit();
    }
    const hdr = try dns.parseHeader(resp.body.slice());

    try std.testing.expectEqual(@as(u4, 9), hdr.rcode);
}

test "upstreams.strategy/group: adaptive_score picks lowest score" {
    const allocator = std.testing.allocator;

    var h1 = FakeAsyncDriver{ .mode = .ok, .rcode = 6 };
    var h2 = FakeAsyncDriver{ .mode = .ok, .rcode = 8 };
    var hs1 = [_]async_driver_mod.AsyncDriver{h1.asDriver()};
    var hs2 = [_]async_driver_mod.AsyncDriver{h2.asDriver()};

    var s1 = makeServer("s1", allocator, hs1[0..]);
    defer s1.deinit();
    var s2 = makeServer("s2", allocator, hs2[0..]);
    defer s2.deinit();

    const members = [_]upstreams.Upstream{ .{ .server = &s1 }, .{ .server = &s2 } };

    var g = try upstreams.Group.init(std.testing.io, "g", allocator, members[0..], .adaptive_score);
    defer g.deinit();

    // ewma_latency_x1024: 500ms × 1024 = 512000 (member0), 10ms × 1024 = 10240 (member1)
    g.strategy_ctx.adaptive_score.stats[0].total_queries.store(100, .release);
    g.strategy_ctx.adaptive_score.stats[0].successful_queries.store(100, .release);
    g.strategy_ctx.adaptive_score.stats[0].ewma_latency_x1024.store(512_000, .release);
    g.strategy_ctx.adaptive_score.stats[0].total_penalty_ms.store(0, .release);

    g.strategy_ctx.adaptive_score.stats[1].total_queries.store(100, .release);
    g.strategy_ctx.adaptive_score.stats[1].successful_queries.store(100, .release);
    g.strategy_ctx.adaptive_score.stats[1].ewma_latency_x1024.store(10_240, .release);
    g.strategy_ctx.adaptive_score.stats[1].total_penalty_ms.store(0, .release);

    const qname = "adaptive-score.unit.test";
    const q = try buildDnsQuery(allocator, 0x3003, qname, 1);
    defer allocator.free(q);

    const resp = try upstream_blocking.queryBlocking(&g, qname, 1, q, "t8", null);
    defer {
        var owned_response = resp;
        owned_response.deinit();
    }
    const hdr = try dns.parseHeader(resp.body.slice());

    try std.testing.expectEqual(@as(u4, 8), hdr.rcode);

    const stats = &g.strategy_ctx.adaptive_score.stats[0];
    stats.ewma_latency_x1024.store(10 * 1024 + 1, .release);
    for ([_]struct { successes: u64, penalty: u64, score: u64 }{
        .{ .successes = 0, .penalty = 3, .score = 13 * 1024 },
        .{ .successes = 2, .penalty = 3, .score = 11 * 1024 + 512 },
        .{ .successes = 2, .penalty = 4, .score = 12 * 1024 },
        .{ .successes = std.math.maxInt(u64), .penalty = 0, .score = 10 * 1024 },
        .{ .successes = std.math.maxInt(u64), .penalty = std.math.maxInt(u64), .score = 11 * 1024 },
    }) |case| {
        stats.successful_queries.store(case.successes, .release);
        stats.total_penalty_ms.store(case.penalty, .release);
        try std.testing.expectEqual(case.score, stats.getScore());
    }
}

test "upstreams.group: single member is invalid" {
    const allocator = std.testing.allocator;

    var h1 = FakeAsyncDriver{ .mode = .ok, .rcode = 12 };
    var hs1 = [_]async_driver_mod.AsyncDriver{h1.asDriver()};
    var s1 = makeServer("s1", allocator, hs1[0..]);
    defer s1.deinit();

    const members = [_]upstreams.Upstream{.{ .server = &s1 }};

    try std.testing.expectError(error.InvalidGroupMembers, upstreams.Group.init(std.testing.io, "g", allocator, members[0..], .race));
}

test "upstreams.strategy/group: race picks only successful member" {
    const allocator = std.testing.allocator;

    var h1 = FakeAsyncDriver{ .mode = .ok, .rcode = 10 };
    var h2 = FakeAsyncDriver{ .mode = .fail, .rcode = 0 };
    var hs1 = [_]async_driver_mod.AsyncDriver{h1.asDriver()};
    var hs2 = [_]async_driver_mod.AsyncDriver{h2.asDriver()};

    var s1 = makeServer("s1", allocator, hs1[0..]);
    defer s1.deinit();
    var s2 = makeServer("s2", allocator, hs2[0..]);
    defer s2.deinit();

    const members = [_]upstreams.Upstream{ .{ .server = &s1 }, .{ .server = &s2 } };

    var g = try upstreams.Group.init(std.testing.io, "g", allocator, members[0..], .race);
    defer g.deinit();

    const qname = "race-ok.unit.test";
    const q = try buildDnsQuery(allocator, 0x4002, qname, 1);
    defer allocator.free(q);

    const resp = try upstream_blocking.queryBlocking(&g, qname, 1, q, "t10", null);
    defer {
        var owned_response = resp;
        owned_response.deinit();
    }

    const hdr = try dns.parseHeader(resp.body.slice());
    try std.testing.expectEqual(@as(u4, 10), hdr.rcode);
}

test "upstreams.strategy/group: race returns error when all members fail" {
    const allocator = std.testing.allocator;

    var h1 = FakeAsyncDriver{ .mode = .fail, .rcode = 0 };
    var h2 = FakeAsyncDriver{ .mode = .fail, .rcode = 0 };
    var hs1 = [_]async_driver_mod.AsyncDriver{h1.asDriver()};
    var hs2 = [_]async_driver_mod.AsyncDriver{h2.asDriver()};

    var s1 = makeServer("s1", allocator, hs1[0..]);
    defer s1.deinit();
    var s2 = makeServer("s2", allocator, hs2[0..]);
    defer s2.deinit();

    const members = [_]upstreams.Upstream{ .{ .server = &s1 }, .{ .server = &s2 } };

    var g = try upstreams.Group.init(std.testing.io, "g", allocator, members[0..], .race);
    defer g.deinit();

    const qname = "race-fail.unit.test";
    const q = try buildDnsQuery(allocator, 0x4003, qname, 1);
    defer allocator.free(q);

    try std.testing.expectError(error.AllUpstreamsFailed, upstream_blocking.queryBlocking(&g, qname, 1, q, "t11", null));
}

test "upstreams.strategy/group: race fanout uses member budgets without a derived worker limit" {
    const allocator = std.testing.allocator;

    var active = std.atomic.Value(u32).init(0);
    var peak = std.atomic.Value(u32).init(0);

    var h1 = FakeAsyncDriver{ .mode = .fail, .rcode = 0, .delay_ns = 20 * std.time.ns_per_ms, .active_counter = &active, .peak_counter = &peak };
    var h2 = FakeAsyncDriver{ .mode = .fail, .rcode = 0, .delay_ns = 20 * std.time.ns_per_ms, .active_counter = &active, .peak_counter = &peak };
    var h3 = FakeAsyncDriver{ .mode = .fail, .rcode = 0, .delay_ns = 20 * std.time.ns_per_ms, .active_counter = &active, .peak_counter = &peak };
    var h4 = FakeAsyncDriver{ .mode = .fail, .rcode = 0, .delay_ns = 20 * std.time.ns_per_ms, .active_counter = &active, .peak_counter = &peak };
    var h5 = FakeAsyncDriver{ .mode = .fail, .rcode = 0, .delay_ns = 20 * std.time.ns_per_ms, .active_counter = &active, .peak_counter = &peak };
    var h6 = FakeAsyncDriver{ .mode = .fail, .rcode = 0, .delay_ns = 20 * std.time.ns_per_ms, .active_counter = &active, .peak_counter = &peak };
    var hs1 = [_]async_driver_mod.AsyncDriver{h1.asDriver()};
    var hs2 = [_]async_driver_mod.AsyncDriver{h2.asDriver()};
    var hs3 = [_]async_driver_mod.AsyncDriver{h3.asDriver()};
    var hs4 = [_]async_driver_mod.AsyncDriver{h4.asDriver()};
    var hs5 = [_]async_driver_mod.AsyncDriver{h5.asDriver()};
    var hs6 = [_]async_driver_mod.AsyncDriver{h6.asDriver()};

    var s1 = makeServer("s1", allocator, hs1[0..]);
    defer s1.deinit();
    var s2 = makeServer("s2", allocator, hs2[0..]);
    defer s2.deinit();
    var s3 = makeServer("s3", allocator, hs3[0..]);
    defer s3.deinit();
    var s4 = makeServer("s4", allocator, hs4[0..]);
    defer s4.deinit();
    var s5 = makeServer("s5", allocator, hs5[0..]);
    defer s5.deinit();
    var s6 = makeServer("s6", allocator, hs6[0..]);
    defer s6.deinit();

    const members = [_]upstreams.Upstream{ .{ .server = &s1 }, .{ .server = &s2 }, .{ .server = &s3 }, .{ .server = &s4 }, .{ .server = &s5 }, .{ .server = &s6 } };

    var g = try upstreams.Group.init(std.testing.io, "g", allocator, members[0..], .race);
    defer g.deinit();

    const qname = "race-bounded.unit.test";
    const q = try buildDnsQuery(allocator, 0x4004, qname, 1);
    defer allocator.free(q);

    try std.testing.expectError(error.AllUpstreamsFailed, upstream_blocking.queryBlocking(&g, qname, 1, q, "t12", null));

    const observed_peak = peak.load(.acquire);
    try std.testing.expect(observed_peak != 0);
    try std.testing.expect(observed_peak <= members.len);
    const snapshot = try g.snapshotMetrics(allocator);
    defer allocator.free(snapshot.members);
    try std.testing.expectEqual(members.len, snapshot.race_last_parallelism);
    try std.testing.expectEqual(@as(u64, members.len), snapshot.race_submitted_total);
    for (snapshot.members) |member| try std.testing.expectEqual(@as(u64, 1), member.selected_total);
}

test "upstreams.group: empty members are invalid" {
    const allocator = std.testing.allocator;

    try std.testing.expectError(error.InvalidGroupMembers, upstreams.Group.init(std.testing.io, "g", allocator, &.{}, .round_robin));
}

test "upstreams.group: deinit wakes when active queries drain" {
    const allocator = std.testing.allocator;

    var h1 = FakeAsyncDriver{ .mode = .ok, .rcode = 2 };
    var h2 = FakeAsyncDriver{ .mode = .ok, .rcode = 5 };
    var hs1 = [_]async_driver_mod.AsyncDriver{h1.asDriver()};
    var hs2 = [_]async_driver_mod.AsyncDriver{h2.asDriver()};
    var s1 = makeServer("s1", allocator, hs1[0..]);
    defer s1.deinit();
    var s2 = makeServer("s2", allocator, hs2[0..]);
    defer s2.deinit();

    const members = [_]upstreams.Upstream{ .{ .server = &s1 }, .{ .server = &s2 } };
    var group = try upstreams.Group.init(std.testing.io, "drain-wakeup", allocator, members[0..], .round_robin);
    try std.testing.expect(try group.lifetime.acquire());

    const worker = try std.Thread.spawn(.{}, upstreams.Group.deinit, .{&group});
    while (!group.lifetime.isClosed()) {
        std.Thread.yield() catch {};
    }
    group.finishActiveQuery();
    worker.join();

    try std.testing.expectEqual(@as(usize, 0), group.lifetime.users());
    try std.testing.expectEqual(@as(usize, 0), group.members.len);
}

test "upstreams.group: exclusive async failure does not advance round robin" {
    const allocator = std.testing.allocator;

    var driver = FakeAsyncDriver{ .mode = .ok, .rcode = 0 };
    var driver2 = FakeAsyncDriver{ .mode = .ok, .rcode = 0 };
    var drivers = [_]async_driver_mod.AsyncDriver{driver.asDriver()};
    var drivers2 = [_]async_driver_mod.AsyncDriver{driver2.asDriver()};
    var server = upstreams.Server{
        .name = "u-exclusive-async",
        .allocator = allocator,
        .resolver = .{
            .workers = 1,
            .name = "u-exclusive-async",
            .allocator = allocator,
            .async_drivers = drivers[0..],
            .owns_async_drivers = false,
            .query_limit = drivers.len,
            .protocol_type = .tcp,
        },
    };
    defer server.deinit();
    var server2 = upstreams.Server{
        .name = "u-exclusive-async-2",
        .allocator = allocator,
        .resolver = .{
            .workers = 1,
            .name = "u-exclusive-async-2",
            .allocator = allocator,
            .async_drivers = drivers2[0..],
            .owns_async_drivers = false,
            .query_limit = drivers2.len,
            .protocol_type = .tcp,
        },
    };
    defer server2.deinit();

    var members = [_]upstreams.Upstream{ .{ .server = &server }, .{ .server = &server2 } };
    var ctx = AsyncCapture{};
    defer ctx.deinit();
    var g = try upstreams.Group.init(std.testing.io, "g", allocator, members[0..], .round_robin);
    defer g.deinit();

    const q = try buildDnsQuery(allocator, 0x3457, "exclusive-async.unit.test", 1);
    defer allocator.free(q);

    upstream_blocking.prepare(&g) catch |err| switch (err) {
        error.Stopping, error.Interrupted => {},
        else => return err,
    };
    var op = try g.submitAsync(.{
        .name = "exclusive-async.unit.test",
        .qtype = 1,
        .query_packet = q,
        .request_id = [_]u8{ 'G', 'R', 'P', 'U', 'N', 'S', 'U', 'P' },
        .generation = 1,
        .completion_ctx = &ctx,
        .completion_fn = AsyncCapture.complete,
    });
    try ctx.wait(&op);
    op.cancel();

    try std.testing.expect(ctx.err == null);
    try std.testing.expect(ctx.body.slice().len != 0);
    try std.testing.expectEqual(@as(usize, 1), g.strategy_ctx.round_robin.current.load(.acquire));
}

test "upstreams.group: startup fails before admission when a backup cannot initialize" {
    const allocator = std.testing.allocator;

    var driver = FakeAsyncDriver{ .mode = .ok, .rcode = 0 };
    var drivers = [_]async_driver_mod.AsyncDriver{driver.asDriver()};
    var primary = makeServer("failover-primary", allocator, drivers[0..]);
    defer primary.deinit();
    var backup = upstreams.Server{
        .name = "failover-uninitialized-backup",
        .allocator = allocator,
        .resolver = .{
            .workers = 1,
            .name = "failover-uninitialized-backup",
            .allocator = allocator,
            .query_limit = wizdns.runtime.limits.DEFAULT_UPSTREAM_QUERY_CONCURRENCY,
            .protocol_type = .udp,
        },
    };
    defer backup.deinit();

    var members = [_]upstreams.Upstream{ .{ .server = &primary }, .{ .server = &backup } };
    var group = try upstreams.Group.init(std.testing.io, "failover-no-prewarm", allocator, members[0..], .failover);
    defer group.deinit();

    try std.testing.expectError(error.ProtocolHandlerNotInitialized, upstream_blocking.prepare(&group));
    try std.testing.expectEqual(@as(usize, 0), driver.submit_count);
}

test "upstream: qname hash ignores only the root dot" {
    const hash = wizdns.internals.upstream.strategy.hashDomain;
    try std.testing.expectEqual(hash("A\\."), hash("a\\.."));
    try std.testing.expect(hash("a\\.") != hash("a"));
    try std.testing.expectEqual(hash("a\\\\"), hash("A\\\\."));
}
