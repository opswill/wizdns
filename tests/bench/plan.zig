// One executable plan supplies all transport dimensions to the runner and reporter.
const std = @import("std");
const runtime = @import("../cases/support/dns_client_runtime.zig");
const Workload = @import("proxy.zig").Workload;
pub const Protocol = @FieldType(runtime.client_mod.protocol.ProtocolConfig, "protocol");
pub const Suite = enum { quick, core, proxy, listener, upstream, cache, rules, pressure, all };
pub const warmup = 100;
const clients = [_]Protocol{ .udp, .tcp, .dot, .doh1, .doh2, .doh3, .doq };

pub const Target = enum {
    udp,
    tcp,
    dot,
    doh1,
    doh2,
    doh3,
    doq,
    auto_h1,
    auto_h2,

    pub fn protocol(self: Target) Protocol {
        return switch (self) {
            .auto_h1 => .doh1,
            .auto_h2 => .doh2,
            inline else => |tag| @field(Protocol, @tagName(tag)),
        };
    }

    pub fn auto(self: Target) bool {
        return self == .auto_h1 or self == .auto_h2;
    }
};

pub const Scenario = struct {
    suite: Suite = .listener,
    protocol: Protocol = .udp,
    workload: Workload = .forward,
    workers: usize = 2,
    clients: usize = 1,
    listener_q: usize = 128,
    server_u: usize = 64,
    upstream: Target = .udp,
    profile: enum { steady, admission, connections, streams, upstream_limit, mixed_http, reconnect, resumed, direct } = .steady,
    inflight_per_client: usize = 0,
    queries_per_client: usize = 0,

    pub fn peer(self: Scenario) bool {
        return (self.suite == .upstream and !self.workload.twoServers()) or self.upstream != .udp;
    }
};

pub fn create(a: std.mem.Allocator, suite: Suite, queries: usize, window: usize) ![]Scenario {
    var list: std.ArrayList(Scenario) = .empty;
    errdefer list.deinit(a);
    if (suite == .quick or suite == .all or suite == .proxy) {
        for ([_]Workload{ .rule, .resource, .reply, .cache_default, .cache, .forward, .rewrite_ttl, .mixed, .round_robin, .retry_mark, .aaaa }) |workload|
            try list.append(a, .{ .suite = .proxy, .workload = workload });
        try list.append(a, .{ .suite = .proxy, .protocol = .doh2, .upstream = .dot });
        try list.append(a, .{ .suite = .proxy, .protocol = .doq, .upstream = .doh3 });
        try list.append(a, .{ .suite = .proxy, .profile = .direct });
    }
    if (suite == .cache or suite == .all) {
        for ([_]Workload{ .cache_default, .cache_bypass, .cache_time, .cache_continue, .cache, .negative, .nodata, .cold, .hit50, .hit90, .hit99, .working_set, .eviction, .expired, .stale, .prefetch }) |workload|
            try list.append(a, .{ .suite = .cache, .workload = workload });
        try list.append(a, .{ .suite = .cache, .workload = .cache, .workers = 4, .clients = 4 });
    }
    if (suite == .quick or suite == .listener or suite == .all or suite == .pressure) {
        const workers: []const usize = if (suite == .quick) &.{2} else &.{ 1, 2, 4 };
        const counts: []const usize = if (suite == .quick) &.{4} else &.{ 1, 4 };
        for (clients) |protocol| for ([_]Workload{ .rule, .cache, .forward }) |workload| for (workers) |w| for (counts) |count| {
            const stress = suite == .pressure;
            const multiplex = protocol == .doh2 or protocol == .doh3 or protocol == .doq;
            try list.append(a, .{
                .suite = if (stress) .pressure else .listener,
                .protocol = protocol,
                .workload = workload,
                .workers = w,
                .clients = count,
                .listener_q = if (stress) 4 else 128,
                .profile = if (!stress) .steady else if (multiplex) .streams else .admission,
            });
        };
        if (suite == .pressure) {
            // H1 has one request per connection. Probe the next handshake with all credits held.
            try list.append(a, .{ .suite = .pressure, .protocol = .doh1, .clients = 4, .listener_q = 4, .profile = .connections });
            try list.append(a, .{ .suite = .pressure, .server_u = 1, .profile = .upstream_limit });
            try list.append(a, .{ .suite = .pressure, .protocol = .doh2, .clients = 3, .listener_q = 4, .profile = .mixed_http });
        }
        if (suite == .listener or suite == .all) {
            try list.append(a, .{ .protocol = .doh2, .clients = 3, .profile = .mixed_http });
            for (clients[1..]) |protocol| try list.append(a, .{ .protocol = protocol, .profile = .reconnect });
            for ([_]Protocol{ .doq, .doh3 }) |protocol| try list.append(a, .{ .protocol = protocol, .profile = .resumed });
        }
    }
    if (suite == .quick or suite == .upstream or suite == .all) {
        for (std.meta.tags(Target)) |target| try list.append(a, .{ .suite = .upstream, .upstream = target });
        if (suite != .quick) for ([_]Workload{ .round_robin, .qname_hash, .least_inflight, .adaptive_score, .random, .race, .failover }) |workload|
            try list.append(a, .{ .suite = .upstream, .workload = workload });
    }
    for (list.items) |*case| {
        // QUIC peers may retain idle connection IDs until timeout. Bound churn separately.
        const churn = case.profile == .reconnect or case.profile == .resumed;
        case.queries_per_client = if (churn) @min(queries, 32) else queries;
        case.inflight_per_client = if (case.protocol == .doh1 or churn or case.profile == .mixed_http or case.workload.serial()) 1 else @min(queries, window);
    }
    return list.toOwnedSlice(a);
}

test "benchmark: plan separates churn from throughput and preserves the H1 window" {
    const a = std.testing.allocator;
    const cases = try create(a, .all, 5000, 16);
    defer a.free(cases);
    for (cases, 0..) |case, i| {
        try std.testing.expect(case.suite != .pressure);
        if (case.protocol == .doh1 or case.profile == .mixed_http) try std.testing.expectEqual(1, case.inflight_per_client);
        if (case.profile == .reconnect or case.profile == .resumed) try std.testing.expectEqual(32, case.queries_per_client);
        for (cases[0..i]) |prior| try std.testing.expect(!std.meta.eql(case, prior));
    }
}
