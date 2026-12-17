// Test support for case transport.

const std = @import("std");
const dns_query_client = @import("../../support/dns/dns_query_client.zig");

const async_query = @import("../../support/dns/async_query.zig");
const dns_client_runtime = @import("dns_client_runtime.zig");
const spec = @import("case_spec.zig");

pub const ListenerPorts = struct {
    udp: u16,
    tcp: u16,
    dot: u16,
    doh: u16,
    doh3: u16,
    doq: u16,
};

fn buildQueryPacket(allocator: std.mem.Allocator, query: spec.Query, id: u16) ![]u8 {
    const base = try dns_client_runtime.buildDnsQuery(allocator, id, query.qname, query.qtype);
    errdefer allocator.free(base);

    const edns_cfg = query.edns orelse return base;

    var builder = dns_client_runtime.dns.edns.EdnsOptBuilder.init(allocator);
    defer builder.deinit();
    builder.dnssec_ok = edns_cfg.dnssec_ok;

    if (edns_cfg.ecs) |cidr| {
        var ecs = try dns_client_runtime.dns.edns.EcsOption.fromCidr(cidr, allocator);
        defer allocator.free(ecs.address);
        try builder.setEcs(&ecs);
    }

    var opt = try builder.build();
    defer opt.deinitOwned(allocator);

    const modified = try dns_client_runtime.dns.modifyEdns(base, &opt, allocator);
    allocator.free(base);
    return modified;
}

fn queryOverTcpPacket(port: u16, payload: []const u8, timeout_ms: u32) ![]u8 {
    const allocator = std.testing.allocator;

    var framed = try allocator.alloc(u8, 2 + payload.len);
    defer allocator.free(framed);
    std.mem.writeInt(u16, framed[0..2], @intCast(payload.len), .big);
    @memcpy(framed[2..], payload);

    const sockfd = try dns_client_runtime.connectLoopbackTcp(port, timeout_ms, null);
    defer dns_client_runtime.socket.close(sockfd);
    const deadline = dns_client_runtime.net.makeDeadlineNs(timeout_ms);
    try dns_client_runtime.sendAll(sockfd, framed, deadline);

    var len_buf: [2]u8 = undefined;
    try dns_client_runtime.recvExact(sockfd, &len_buf, deadline);

    const resp_len: usize = std.mem.readInt(u16, len_buf[0..2], .big);
    if (resp_len < 12 or resp_len > 65535) return error.InvalidPacket;

    const resp = try allocator.alloc(u8, resp_len);
    errdefer allocator.free(resp);

    try dns_client_runtime.recvExact(sockfd, resp, deadline);

    return resp;
}

pub fn assertResponseMatches(query: spec.Query, expect: spec.Expect, request: []const u8, packet: []const u8) !void {
    const allocator = std.testing.allocator;
    const validation = dns_client_runtime.dns.response_validation;
    const rcode = try validation.validateResponseMatchesExpectation(packet, try validation.queryExpectation(request));
    try std.testing.expectEqual(expect.rcode, rcode);
    const header = try dns_client_runtime.dns.parseHeader(packet);

    if (expect.answer_ip == null and expect.answer_ttl == null) return;

    try std.testing.expect(header.ancount >= 1);
    var pos: usize = dns_client_runtime.dns.framing.HEADER_BYTES;
    _ = try dns_client_runtime.dns.wire_scan.scanQuestion(packet, &pos);

    const rr = try dns_client_runtime.dns.parseResourceRecord(packet, &pos, allocator);
    defer allocator.free(rr.name);
    try std.testing.expect(std.ascii.eqlIgnoreCase(std.mem.trimEnd(u8, query.qname, "."), std.mem.trimEnd(u8, rr.name, ".")));
    try std.testing.expectEqual(@as(u16, 1), rr.class);
    if (expect.answer_ip != null) try std.testing.expectEqual(query.qtype, rr.rtype);

    if (expect.answer_ttl) |ttl| try std.testing.expectEqual(ttl, rr.ttl);
    if (expect.answer_ip) |ip| {
        const actual_ip = (try dns_client_runtime.dns.extractIpFromRdata(rr.rtype, rr.rdata, allocator)) orelse return error.TestUnexpectedResult;
        defer allocator.free(actual_ip);
        try std.testing.expectEqualStrings(ip, actual_ip);
    }
}

fn queryOverDriver(query: spec.Query, ports: ListenerPorts, packet: []const u8) ![]const u8 {
    const protocol = if (std.mem.eql(u8, query.protocol, "doh"))
        .doh1
    else
        @import("wizdns").wire.dns_transport.Protocol.fromString(query.protocol) orelse return error.UnsupportedProtocol;
    const port = switch (protocol) {
        .dot => ports.dot,
        .doh, .doh1, .doh2 => ports.doh,
        .doh3 => ports.doh3,
        .doq => ports.doq,
        else => return error.UnsupportedProtocol,
    };
    const allocator = std.testing.allocator;
    var driver = try dns_client_runtime.client_factory.createAsyncDriver(std.testing.io, allocator, .{
        .protocol = protocol,
        .request_capacity = 8,
        .address = "127.0.0.1",
        .port = port,
        .tls_config = .{
            .insecure_skip_verify = true,
            .min_version = if (protocol == .doh3 or protocol == .doq) .tls_1_3 else .tls_1_2,
        },
        .timeout_ms = query.timeout_ms,
    });
    defer driver.deinit();
    return async_query.query(driver, packet, allocator, query.timeout_ms, 1, "CASE0001".*);
}

pub fn runSingleQuery(query: spec.Query, expect: spec.Expect, ports: ListenerPorts, id: u16) !void {
    const allocator = std.testing.allocator;
    const packet = try buildQueryPacket(allocator, query, id);
    defer allocator.free(packet);

    if (expect.timeout) {
        if (std.mem.eql(u8, query.protocol, "udp")) {
            try std.testing.expectError(error.Timeout, dns_query_client.queryDnsOverUdpRaw(ports.udp, packet, query.timeout_ms, allocator));
            return;
        }
        if (std.mem.eql(u8, query.protocol, "tcp")) {
            try std.testing.expectError(error.Timeout, queryOverTcpPacket(ports.tcp, packet, query.timeout_ms));
            return;
        }
        return error.UnsupportedProtocol;
    }

    const response = if (std.mem.eql(u8, query.protocol, "udp"))
        try dns_query_client.queryDnsOverUdpRaw(ports.udp, packet, query.timeout_ms, allocator)
    else if (std.mem.eql(u8, query.protocol, "tcp"))
        try queryOverTcpPacket(ports.tcp, packet, query.timeout_ms)
    else
        try queryOverDriver(query, ports, packet);
    defer allocator.free(response);

    try assertResponseMatches(query, expect, packet, response);
}
