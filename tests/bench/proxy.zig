// DNS proxy workloads share the same client, upstream fixtures and measurement boundaries.
const std = @import("std");
const runtime = @import("../cases/support/dns_client_runtime.zig");
const dns = runtime.dns;

pub const Workload = enum {
    rule,
    resource,
    reply,
    cache_default,
    cache_bypass,
    cache_time,
    cache_continue,
    cache,
    forward,
    rewrite_ttl,
    mixed,
    round_robin,
    retry_mark,
    aaaa,
    qname_hash,
    least_inflight,
    adaptive_score,
    random,
    race,
    failover,
    negative,
    nodata,
    cold,
    hit50,
    hit90,
    hit99,
    working_set,
    eviction,
    expired,
    stale,
    prefetch,

    pub fn serial(self: Workload) bool {
        return self == .expired or self == .stale or self == .prefetch or self == .failover;
    }

    pub fn unique(self: Workload) bool {
        return switch (self) {
            .cold, .hit50, .hit90, .hit99, .eviction, .qname_hash => true,
            else => false,
        };
    }
    pub fn period(self: Workload) usize {
        return switch (self) {
            .hit50 => 2,
            .hit90 => 10,
            .hit99 => 100,
            else => 1,
        };
    }
    pub fn group(self: Workload) bool {
        return switch (self) {
            .round_robin, .qname_hash, .least_inflight, .adaptive_score, .random, .race, .failover => true,
            else => false,
        };
    }
    pub fn refresh(self: Workload) bool {
        return self == .stale or self == .prefetch;
    }

    pub fn usesCache(self: Workload) bool {
        return switch (self) {
            .cache_default, .cache_bypass, .cache_time, .cache_continue, .cache, .cold, .hit50, .hit90, .hit99, .working_set, .negative, .nodata, .eviction, .expired, .stale, .prefetch => true,
            else => false,
        };
    }

    pub fn twoServers(self: Workload) bool {
        return self.group() or self == .retry_mark or self == .cache_continue;
    }

    pub fn extraUpstreams(self: Workload, a: std.mem.Allocator, port: u16) ![]u8 {
        if (!self.twoServers()) return a.dupe(u8, "");
        var buf: [128]u8 = undefined;
        const group_json = if (self.group()) try std.fmt.bufPrint(&buf,
            \\,{{"group":{{"name":"pool","members":["local","second"],"strategy":"{t}"}}}}
        , .{self}) else "";
        return a.print(
            \\,{{"server":{{"name":"second","protocol":"udp","address":"127.0.0.1","port":{d},"query_concurrency":64}}}}{s}
        , .{ port, group_json });
    }

    pub fn policy(self: Workload) []const u8 {
        const block =
            \\{"match":{"qname":{"full":["benchmark.listener.test"]}},"actions":[{"reject":{"rcode":"NXDOMAIN"}}]}
        ;
        const local =
            \\{"match":{"qname":{"full":["local.listener.test"]}},"actions":[{"reply":{"rcode":"NOERROR","ttl":600,"answer":[{"name":"local.listener.test","type":"A","data":"192.0.2.2"}]}}]}
        ;
        const route =
            \\{"match":{"qname":{"full":["benchmark.listener.test"]}},"actions":[{"forward":{"upstream":"local"}}]}
        ;
        const prefix =
            \\"rules":[{"name":"route","request":[
        ;
        const end = "]}]";
        return switch (self) {
            .rule => prefix ++ block ++ end,
            .reply => prefix ++ local ++ end,
            .resource =>
            \\"resources":[{"name":"block","type":"inline","format":"domain_list","source":{"data":["benchmark.listener.test"]}}],
            \\"rules":[{"name":"route","request":[{"match":{"qname":{"resource":["block"]}},"actions":[{"reject":{"rcode":"NXDOMAIN"}}]}]}]
            ,
            .mixed => prefix ++ block ++ "," ++ local ++
                \\,{"match":{"listener":["bench"]},"actions":[{"forward":{"upstream":"local"}}]}]}]
            ,
            .round_robin, .qname_hash, .least_inflight, .adaptive_score, .random, .race, .failover => prefix ++
                \\{"match":{"listener":["bench"]},"actions":[{"forward":{"upstream":"pool"}}]}]}]
            ,
            .rewrite_ttl => prefix ++ route ++
                \\],"response":[{"match":{"answer":{"type":["A"]}},"actions":[{"modify":{"set":{"ttl":7}}},{"accept":{}}]}]}]
            ,
            .retry_mark, .cache_continue => prefix ++ route ++
                \\],"response":[{"match":{"rcode":["0"]},"actions":[{"continue":{"mark":"retry"}}]}]},
                \\{"name":"retry","request":[{"match":{"mark":"retry"},"actions":[{"forward":{"upstream":"second"}}]}]}]
            ,
            .cache_default => "\"rules\":[]",
            .cache_bypass => prefix ++
                \\{"match":{"listener":["bench"]},"actions":[{"modify":{"set":{"cache":false}}},{"forward":{"upstream":"local"}}]}]}]
            ,
            .cache_time => prefix ++
                \\{"match":{"time_range":[{"start_time":"00:00","end_time":"12:00"},{"start_time":"11:59","end_time":"00:01"}]},"actions":[{"forward":{"upstream":"local"}}]}]}]
            ,
            .cache, .forward, .aaaa, .negative, .nodata, .expired, .stale, .prefetch => prefix ++ route ++ end,
            .cold, .hit50, .hit90, .hit99, .working_set, .eviction => prefix ++
                \\{"match":{"listener":["bench"]},"actions":[{"forward":{"upstream":"local"}}]}]}]
            ,
        };
    }

    pub fn checkCounts(self: Workload, successful: usize, first: usize, second: usize) !void {
        if (self == .race) {
            if (first + second < successful or first > successful or second > successful) return error.RaceFanout;
            return;
        }
        if (self == .failover) {
            if (second != successful or first == 0 or first > successful) return error.FailoverRouting;
            return;
        }
        if (self.refresh()) return;
        const expected = switch (self) {
            .rule, .resource, .reply, .cache_default, .cache_time, .cache, .negative, .nodata, .working_set => 0,
            .hit50, .hit90, .hit99 => successful / self.period(),
            .expired => 1,
            .mixed => successful / 4 * 2 + @min(successful % 4, 2),
            .retry_mark => successful * 2,
            else => successful,
        };
        try std.testing.expectEqual(expected, first + second);
        if (self == .cache_continue) try std.testing.expectEqual(0, second);
        if (self == .retry_mark) try std.testing.expectEqual(successful, second);
        if (self == .round_robin) try std.testing.expect(@max(first, second) - @min(first, second) <= 1);
    }
};

pub const Request = struct {
    packet: []const u8,
    question: dns.response_validation.QueryExpectation,
    answer: enum { blocked, local, forwarded, rewritten, second, aaaa, nodata },

    pub fn prepare(a: std.mem.Allocator, workload: Workload, index: usize) !Request {
        const name = switch (workload) {
            .mixed => ([_][]const u8{ "one.listener.test", "two.listener.test", "benchmark.listener.test", "local.listener.test" })[index],
            .reply => "local.listener.test",
            else => "benchmark.listener.test",
        };
        return named(a, workload, index, name);
    }
    fn named(a: std.mem.Allocator, workload: Workload, index: usize, name: []const u8) !Request {
        const packet = try runtime.buildDnsQuery(a, 0, name, if (workload == .aaaa) 28 else 1);
        return .{
            .packet = packet,
            .question = try dns.response_validation.queryExpectation(packet),
            .answer = switch (workload) {
                .mixed => switch (index) {
                    2 => .blocked,
                    3 => .local,
                    else => .forwarded,
                },
                .rule, .resource, .negative => .blocked,
                .aaaa => .aaaa,
                .nodata => .nodata,
                .reply => .local,
                .rewrite_ttl => .rewritten,
                .retry_mark, .cache_continue => .second,
                else => .forwarded,
            },
        };
    }

    pub fn rejected(self: Request, packet: []const u8, allow_rejection: bool) !bool {
        const rcode = try dns.response_validation.validateResponseMatchesExpectation(packet, self.question);
        if (allow_rejection and rcode == 2) return true;
        const header = try dns.parseHeader(packet);
        if (self.answer == .blocked) {
            if (rcode != 3 or header.ancount != 0) return error.ExpectedNxDomain;
        } else if (self.answer == .nodata) {
            if (rcode != 0 or header.ancount != 0 or header.nscount != 1) return error.ExpectedNoData;
        } else {
            if (rcode != 0 or header.ancount != 1) return error.ExpectedAnswer;
            var pos = try dns.wire_scan.questionSectionEnd(packet, 1);
            const rr = try dns.wire_scan.scanResourceRecord(packet, &pos);
            if (self.answer == .aaaa) {
                if (rr.rtype != 28 or rr.class != 1 or !std.mem.eql(u8, packet[rr.rdata_start..rr.rdata_end], &ipv6)) return error.WrongAddress;
                return false;
            }
            const last: u8 = switch (self.answer) {
                .local => 2,
                .second => 3,
                else => 1,
            };
            if (rr.rtype != 1 or rr.class != 1 or !std.mem.eql(u8, packet[rr.rdata_start..rr.rdata_end], &.{ 192, 0, 2, last })) return error.WrongAddress;
            if (self.answer == .rewritten and rr.ttl != 7) return error.WrongTtl;
        }
        return false;
    }
};

test "benchmark: partial mixed cycles and two-server forwarding counts" {
    for ([_]usize{ 0, 1, 2, 2, 2, 3, 4, 4, 4 }, 0..) |count, n| try Workload.mixed.checkCounts(n, count, 0);
    try Workload.retry_mark.checkCounts(5, 5, 5);
    try Workload.round_robin.checkCounts(5, 2, 3);
}

test "benchmark: correct question and rcode cannot mask wrong addresses or TTLs" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const req = try Request.prepare(a, .rewrite_ttl, 0);
    const wrong_ip = try dns.buildHostsResponseWithOptions(req.packet, &.{"192.0.2.2"}, 1, .{}, 7, a);
    const wrong_ttl = try dns.buildHostsResponseWithOptions(req.packet, &.{"192.0.2.1"}, 1, .{}, 600, a);
    try std.testing.expectError(error.WrongAddress, req.rejected(wrong_ip, false));
    try std.testing.expectError(error.WrongTtl, req.rejected(wrong_ttl, false));
}

pub const ipv6 = [_]u8{ 0x20, 1, 0xd, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1 };

pub const Traffic = struct {
    warm: []const Request,
    timed: []const Request,
    pub fn prepare(a: std.mem.Allocator, workload: Workload, queries: usize) !Traffic {
        const size: usize = switch (workload) {
            .mixed => 4,
            .working_set => 32,
            else => 1,
        };
        const warm = try a.alloc(Request, size);
        for (warm, 0..) |*req, i| req.* = if (workload == .working_set)
            try Request.named(a, workload, i, try a.print("warm{d}.test", .{i}))
        else
            try Request.prepare(a, workload, i);
        if (!workload.unique()) return .{ .warm = warm, .timed = warm };
        // Only the hot key is preloaded. Every scheduled miss gets a previously unseen name.
        const timed = try a.alloc(Request, queries);
        for (timed, 0..) |*req, i| req.* = if ((i + 1) % workload.period() == 0)
            try Request.named(a, workload, i, try a.print("cold{d}.test", .{i}))
        else
            warm[0];
        return .{ .warm = warm, .timed = timed };
    }
};

test "benchmark: cache hit targets use unique misses including partial cycles" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    for ([_]Workload{ .cold, .hit50, .hit90, .hit99 }, [_]usize{ 103, 51, 10, 1 }) |workload, expected| {
        const traffic = try Traffic.prepare(arena.allocator(), workload, 103);
        var misses: usize = 0;
        for (traffic.timed) |r| if (!std.mem.eql(u8, r.packet, traffic.warm[0].packet)) {
            misses += 1;
        };
        try std.testing.expectEqual(expected, misses);
        try workload.checkCounts(103, misses, 0);
    }
}
