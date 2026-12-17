// Query variants, representative records and large UDP response fixtures.
const std = @import("std");
const core = @import("core.zig");
const dns = @import("wizdns").wire.dns;
const Record = dns.response_record.ResponseRecord;
const a = std.heap.c_allocator;
const name = "benchmark.listener.test";

fn rr(owner: []const u8, value: dns.response_record.ResponseRecordData) Record {
    return .{ .name = owner, .rtype = std.meta.activeTag(value), .rdata = value, .ttl = 600 };
}

pub fn run(report: *@import("main.zig").Report, packet: []const u8) !void {
    var builder = dns.edns.EdnsOptBuilder.init(a);
    defer builder.deinit();
    builder.dnssec_ok = true;
    builder.udp_size = 1232;
    const opt = try builder.build();
    defer opt.deinitOwned(a);
    const edns = try dns.modifyEdns(packet, &opt, a);
    defer a.free(edns);
    try core.measure(report, "wire", .parse_dnssec_do, edns);

    const alias = "pool.listener.test";
    const target = "edge.listener.test";
    const chain = [_]Record{
        rr(name, .{ .CNAME = alias }), rr(alias, .{ .CNAME = target }), rr(target, .{ .A = .{ 192, 0, 2, 1 } }),
    };
    try core.measure(report, "wire", .build_cname_chain, .{ .packet = packet, .records = &chain });
    // The static reply encoder has no SVCB/HTTPS variant. Validate a compressed
    // service-mode answer as received from an upstream (priority 1, root target).
    inline for (.{ core.Task.validate_https, core.Task.validate_svcb }, .{ 65, 64 }) |task, qtype| {
        const query = try dns.address_query.buildQueryPacket(a, name, qtype);
        defer a.free(query);
        const answer = try a.alloc(u8, query.len + 15);
        defer a.free(answer);
        @memcpy(answer[0..query.len], query);
        answer[2] |= 0x80;
        answer[7] = 1;
        @memcpy(answer[query.len..], &[_]u8{ 0xc0, 12, 0, qtype, 0, 1, 0, 0, 0, 60, 0, 3, 0, 1, 0 });
        try core.measure(report, "wire", task, .{ .packet = query, .answer = answer });
    }
    inline for (.{ core.Task.build_mx, core.Task.build_txt }, .{
        rr(name, .{ .MX = .{ .priority = 10, .exchange = target } }),
        rr(name, .{ .TXT = &@as([240]u8, @splat(120)) }),
    }) |task, record| {
        const query = try dns.address_query.buildQueryPacket(a, name, @backingInt(record.rtype));
        defer a.free(query);
        try core.measure(report, "wire", task, .{ .packet = query, .records = &[_]Record{record} });
    }
    const records: [256]Record = @splat(rr(name, .{ .A = .{ 192, 0, 2, 1 } }));
    const large = try dns.buildReplyResponse(packet, 0, .{}, &records, &.{}, &.{}, a);
    defer a.free(large);
    if (large.len < 4096) return error.SmallFixture;
    try core.measure(report, "wire", .validate_4k, .{ .packet = packet, .answer = large });
    try core.measure(report, "wire", .truncate_1232, large);
}
