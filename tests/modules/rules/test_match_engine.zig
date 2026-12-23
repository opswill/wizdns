// Rules match engine tests.

const std = @import("std");
const ti = @import("wizdns").internals;

const types = @import("wizdns").config.types;
const dns = @import("wizdns").wire.dns;

const request_match = ti.rules.request_match;
const response_match = ti.rules.response_match;
const IpPrefix = @import("wizdns").wire.ip_prefix.IpPrefix;

const dns_resolve = @import("wizdns").platform.compat.dns_resolve;

const buildDnsQuery = @import("../../support/dns/dns_helpers.zig").buildDnsQuery;

fn buildSoaNodata(allocator: std.mem.Allocator, query: []const u8) ![]u8 {
    const response = try allocator.alloc(u8, query.len + 36);
    @memcpy(response[0..query.len], query);
    std.mem.writeInt(u16, response[2..4], 0x8180, .big);
    std.mem.writeInt(u16, response[8..10], 1, .big);
    var pos = query.len;
    response[pos] = 0xc0;
    response[pos + 1] = 0x0c;
    pos += 2;
    std.mem.writeInt(u16, response[pos..][0..2], 6, .big);
    std.mem.writeInt(u16, response[pos + 2 ..][0..2], 1, .big);
    std.mem.writeInt(u32, response[pos + 4 ..][0..4], 60, .big);
    std.mem.writeInt(u16, response[pos + 8 ..][0..2], 24, .big);
    pos += 10;
    response[pos] = 0xc0;
    response[pos + 1] = 0x0c;
    response[pos + 2] = 0xc0;
    response[pos + 3] = 0x0c;
    @memset(response[pos + 4 ..], 0);
    return response;
}

test "rules.match_engine(request): and/or/not + qname/qtype/flags/rcode/mark/source_addr/edns/time_range" {
    const allocator = std.testing.allocator;

    var marks: request_match.MarkList = .empty;
    defer marks.deinit(allocator);
    try marks.append(allocator, "m1");

    const hdr = dns.DnsHeader{
        .id = 1,
        .qr = 0,
        .opcode = 0,
        .aa = 0,
        .tc = 0,
        .rd = 1,
        .ra = 0,
        .z = 0,
        .ad = 0,
        .cd = 0,
        .rcode = 3,
        .qdcount = 1,
        .ancount = 0,
        .nscount = 0,
        .arcount = 0,
    };

    var req_edns_options = [_]dns.edns.EdnsOption{
        .{ .code = .CLIENT_SUBNET, .data = &[_]u8{ 0x00, 0x01, 24, 0, 1, 2, 3 } },
    };
    const req_edns = dns.edns.EdnsOpt{
        .udp_size = 1232,
        .extended_rcode = 0,
        .version = 0,
        .dnssec_ok = true,
        .z = 0,
        .options = req_edns_options[0..],
    };

    const ctx = request_match.RequestMatchContext{
        .listener_name = "l1",
        .request_id = "unit",
        .marks = &marks,
        .source_addr = dns_resolve.initIp4(.{ 10, 1, 2, 3 }, 0),
        .query_domain = "Example.COM",
        .query_domain_lower = "example.com",
        .query_type = 1,
        .request_packet = null,
        .request_header = hdr,
        .request_edns = req_edns,
    };

    const m_qname = types.RequestMatch{ .qname = .{ .full = &.{"example.com"} } };
    const m_qtype = types.RequestMatch{ .qtype = &.{"A"} };
    const m_flags = types.RequestMatch{ .flags = .{ .rd = true } };
    const m_rcode = types.RequestMatch{ .rcode = &.{"NXDOMAIN"} };
    const m_listener = types.RequestMatch{ .listener = &.{"l1"} };
    const m_mark = types.RequestMatch{ .mark = "m1" };
    const m_exists_mark = types.RequestMatch{ .exists = .{ .mark = true } };
    const m_exists_no_mark = types.RequestMatch{ .exists = .{ .mark = false } };
    const source_prefixes = [_]IpPrefix{try IpPrefix.parse("10.0.0.0/8")};
    const m_src = types.RequestMatch{ .source_addr = .{ .addrs = &source_prefixes } };
    const m_exists = types.RequestMatch{ .exists = .{ .edns = .{ .fields = .{ .ecs = true, .cookie = false } } } };
    const m_edns = types.RequestMatch{ .edns = .{ .dnssec_ok = true } };
    const m_time = types.RequestMatch{ .time_range = &.{.{ .start_minutes = 0, .end_minutes = 1439 }} };

    const and_all = [_]types.RequestMatch{ m_qname, m_qtype, m_flags, m_rcode, m_listener, m_mark, m_src, m_exists, m_edns, m_time };
    const m_and = types.RequestMatch{ .@"and" = and_all[0..] };
    try std.testing.expect(try request_match.evaluateRequestMatch(&m_and, &ctx, allocator));

    var reserved_ctx = ctx;
    reserved_ctx.request_header.?.rcode = 12;
    const m_reserved = types.RequestMatch{ .rcode = &.{"RESERVED12"} };
    try std.testing.expect(try request_match.evaluateRequestMatch(&m_reserved, &reserved_ctx, allocator));
    var noerror_ctx = ctx;
    noerror_ctx.request_header.?.rcode = 0;
    const m_nodata = types.RequestMatch{ .rcode = &.{"NODATA"} };
    try std.testing.expect(!(try request_match.evaluateRequestMatch(&m_nodata, &noerror_ctx, allocator)));
    try std.testing.expect(try request_match.evaluateRequestMatch(&m_exists_mark, &ctx, allocator));
    try std.testing.expect(!(try request_match.evaluateRequestMatch(&m_exists_no_mark, &ctx, allocator)));

    const or_one = [_]types.RequestMatch{ types.RequestMatch{ .qtype = &.{"AAAA"} }, m_qname };
    const m_or = types.RequestMatch{ .@"or" = or_one[0..] };
    try std.testing.expect(try request_match.evaluateRequestMatch(&m_or, &ctx, allocator));

    const m_not = types.RequestMatch{ .not = &m_qname };
    try std.testing.expect(!(try request_match.evaluateRequestMatch(&m_not, &ctx, allocator)));
}

test "rules.match_engine(response): rcode/flags and answer RRMatch" {
    const allocator = std.testing.allocator;

    const q = try buildDnsQuery(allocator, 0xCAFE, "example.com", 1);
    defer allocator.free(q);

    const resp = try dns.buildHostsResponse(q, &.{"1.2.3.4"}, 1, allocator);
    defer allocator.free(resp);

    const hdr = try dns.parseHeader(resp);
    try std.testing.expectEqual(@as(u16, 1), hdr.ancount);

    var resp_edns_options = [_]dns.edns.EdnsOption{
        .{ .code = .COOKIE, .data = &[_]u8{ 0x01, 0x02, 0x03, 0x04 } },
    };
    const resp_edns = dns.edns.EdnsOpt{
        .udp_size = 1232,
        .extended_rcode = 0,
        .version = 0,
        .dnssec_ok = false,
        .z = 0,
        .options = resp_edns_options[0..],
    };

    const ctx = response_match.ResponseMatchContext{
        .request_id = "unit",
        .response_packet = resp,
        .response_header = hdr,
        .response_edns = resp_edns,
    };

    const m_rcode = types.ResponseMatch{ .rcode = &.{"NOERROR"} };
    try std.testing.expect(try response_match.evaluateResponseMatch(&m_rcode, &ctx, allocator));

    const m_flags = types.ResponseMatch{ .flags = .{ .ra = false } };
    try std.testing.expect(try response_match.evaluateResponseMatch(&m_flags, &ctx, allocator));

    const m_exists = types.ResponseMatch{ .exists = .{ .answer = true, .additional = false } };
    try std.testing.expect(try response_match.evaluateResponseMatch(&m_exists, &ctx, allocator));

    const m_exists_edns = types.ResponseMatch{ .exists = .{ .edns = .{ .fields = .{ .cookie = true, .ecs = false } } } };
    try std.testing.expect(try response_match.evaluateResponseMatch(&m_exists_edns, &ctx, allocator));

    const m_exists_edns_bad = types.ResponseMatch{ .exists = .{ .edns = .{ .fields = .{ .padding = true } } } };
    try std.testing.expect(!(try response_match.evaluateResponseMatch(&m_exists_edns_bad, &ctx, allocator)));

    var without_opt = ctx;
    without_opt.response_edns = null;
    const no_cookie = types.ResponseMatch{ .exists = .{ .edns = .{ .fields = .{ .cookie = false } } } };
    const no_opt = types.ResponseMatch{ .exists = .{ .edns = .{ .present = false } } };
    try std.testing.expect(!try response_match.evaluateResponseMatch(&no_cookie, &without_opt, allocator));
    try std.testing.expect(try response_match.evaluateResponseMatch(&no_opt, &without_opt, allocator));

    const answer_prefixes = [_]IpPrefix{try IpPrefix.parse("1.2.3.4")};
    const m_answer = types.ResponseMatch{ .answer = .{
        .type = &.{"A"},
        .name = .{ .full = &.{"example.com"} },
        .rdata = .{ .addr = .{ .addrs = &answer_prefixes } },
    } };
    try std.testing.expect(try response_match.evaluateResponseMatch(&m_answer, &ctx, allocator));

    const m_exists_bad = types.ResponseMatch{ .exists = .{ .answer = false } };
    try std.testing.expect(!(try response_match.evaluateResponseMatch(&m_exists_bad, &ctx, allocator)));

    const m_answer_bad = types.ResponseMatch{ .answer = .{ .type = &.{"AAAA"} } };
    try std.testing.expect(!(try response_match.evaluateResponseMatch(&m_answer_bad, &ctx, allocator)));
}

test "rules.match_engine(response): RR name match ignores case" {
    const allocator = std.testing.allocator;

    const q = try buildDnsQuery(allocator, 0xCAEF, "Example.COM", 1);
    defer allocator.free(q);

    const resp = try dns.buildHostsResponse(q, &.{"1.2.3.4"}, 1, allocator);
    defer allocator.free(resp);
    const hdr = try dns.parseHeader(resp);

    const ctx = response_match.ResponseMatchContext{
        .request_id = "unit",
        .response_packet = resp,
        .response_header = hdr,
        .response_edns = null,
    };

    const m_answer = types.ResponseMatch{ .answer = .{
        .type = &.{"A"},
        .name = .{ .full = &.{"example.com"} },
    } };
    try std.testing.expect(try response_match.evaluateResponseMatch(&m_answer, &ctx, allocator));
}

test "rules.match_engine(response): malformed RR counts fail before large allocation" {
    const allocator = std.testing.allocator;

    const q = try buildDnsQuery(allocator, 0xCAEE, "example.com", 1);
    defer allocator.free(q);

    var malformed = try allocator.dupe(u8, q);
    defer allocator.free(malformed);
    malformed[2] = 0x81;
    malformed[3] = 0x80;
    std.mem.writeInt(u16, malformed[6..8], 0xffff, .big);

    const hdr = try dns.parseHeader(malformed);
    const ctx = response_match.ResponseMatchContext{
        .request_id = "unit",
        .response_packet = malformed,
        .response_header = hdr,
        .response_edns = null,
    };

    const m_answer = types.ResponseMatch{ .answer = .{ .type = &.{"A"} } };
    try std.testing.expectError(error.PacketTooShort, response_match.evaluateResponseMatch(&m_answer, &ctx, allocator));
}

test "rules.match_engine(response): NODATA requires NOERROR empty answer and SOA" {
    const allocator = std.testing.allocator;

    const q = try buildDnsQuery(allocator, 0xCAFD, "example.com", 1);
    defer allocator.free(q);

    const nodata = try buildSoaNodata(allocator, q);
    defer allocator.free(nodata);
    const hdr_nodata = try dns.parseHeader(nodata);
    try std.testing.expectEqual(@as(u16, 0), hdr_nodata.ancount);

    const nodata_ctx = response_match.ResponseMatchContext{
        .request_id = "unit",
        .response_packet = nodata,
        .response_header = hdr_nodata,
        .response_edns = null,
    };
    const m_nodata = types.ResponseMatch{ .rcode = &.{"NODATA"} };
    try std.testing.expect(try response_match.evaluateResponseMatch(&m_nodata, &nodata_ctx, allocator));

    var extended_error_ctx = nodata_ctx;
    extended_error_ctx.response_edns = .{
        .udp_size = 1232,
        .extended_rcode = 1,
        .version = 0,
        .dnssec_ok = false,
        .z = 0,
        .options = &.{},
    };
    const m_noerror = types.ResponseMatch{ .rcode = &.{"NOERROR"} };
    try std.testing.expect(!(try response_match.evaluateResponseMatch(&m_noerror, &extended_error_ctx, allocator)));
    try std.testing.expect(!(try response_match.evaluateResponseMatch(&m_nodata, &extended_error_ctx, allocator)));

    var empty_no_soa = try allocator.dupe(u8, q);
    defer allocator.free(empty_no_soa);
    empty_no_soa[2] = 0x81;
    empty_no_soa[3] = 0x80;
    const empty_ctx = response_match.ResponseMatchContext{
        .response_packet = empty_no_soa,
        .response_header = try dns.parseHeader(empty_no_soa),
    };
    try std.testing.expect(!(try response_match.evaluateResponseMatch(&m_nodata, &empty_ctx, allocator)));

    const answer_resp = try dns.buildHostsResponse(q, &.{"1.2.3.4"}, 1, allocator);
    defer allocator.free(answer_resp);
    const hdr_answer = try dns.parseHeader(answer_resp);
    const answer_ctx = response_match.ResponseMatchContext{
        .request_id = "unit",
        .response_packet = answer_resp,
        .response_header = hdr_answer,
        .response_edns = null,
    };
    try std.testing.expect(!(try response_match.evaluateResponseMatch(&m_nodata, &answer_ctx, allocator)));
}

test "rules.match_engine(response): shared parse cache can reset for a new response" {
    const allocator = std.testing.allocator;

    const q1 = try buildDnsQuery(allocator, 0xCA01, "example.com", 1);
    defer allocator.free(q1);
    const resp1 = try dns.buildHostsResponse(q1, &.{"1.2.3.4"}, 1, allocator);
    defer allocator.free(resp1);

    const q2 = try buildDnsQuery(allocator, 0xCA02, "example.net", 1);
    defer allocator.free(q2);
    const resp2 = try dns.buildHostsResponse(q2, &.{"5.6.7.8"}, 1, allocator);
    defer allocator.free(resp2);

    const hdr1 = try dns.parseHeader(resp1);
    const hdr2 = try dns.parseHeader(resp2);

    const ctx1 = response_match.ResponseMatchContext{
        .request_id = "unit",
        .response_packet = resp1,
        .response_header = hdr1,
        .response_edns = null,
    };
    const ctx2 = response_match.ResponseMatchContext{
        .request_id = "unit",
        .response_packet = resp2,
        .response_header = hdr2,
        .response_edns = null,
    };

    const answer_1_prefixes = [_]IpPrefix{try IpPrefix.parse("1.2.3.4")};
    const answer_2_prefixes = [_]IpPrefix{try IpPrefix.parse("5.6.7.8")};
    const m_answer_1 = types.ResponseMatch{ .answer = .{
        .type = &.{"A"},
        .name = .{ .full = &.{"example.com"} },
        .rdata = .{ .addr = .{ .addrs = &answer_1_prefixes } },
    } };
    const m_answer_2 = types.ResponseMatch{ .answer = .{
        .type = &.{"A"},
        .name = .{ .full = &.{"example.net"} },
        .rdata = .{ .addr = .{ .addrs = &answer_2_prefixes } },
    } };

    var parse_cache = dns.response_sections.Cache.init(allocator);
    defer parse_cache.deinit();

    try std.testing.expect(try response_match.evaluateResponseMatchWithCache(&m_answer_1, &ctx1, allocator, &parse_cache));

    parse_cache.reset();
    try std.testing.expect(try response_match.evaluateResponseMatchWithCache(&m_answer_2, &ctx2, allocator, &parse_cache));
}
