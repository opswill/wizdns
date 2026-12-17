// Test support for dns client async protocols.

const std = @import("std");
const async_query = @import("../../support/dns/async_query.zig");
const runtime = @import("dns_client_runtime.zig");

const Protocol = @FieldType(runtime.client_mod.protocol.ProtocolConfig, "protocol");

fn expectDnsRcode(resp: []const u8, expected_rcode: u4, request: []const u8) !void {
    const validation = runtime.dns.response_validation;
    const rcode = try validation.validateResponseMatchesExpectation(resp, try validation.queryExpectation(request));
    if (rcode != expected_rcode) return error.UnexpectedDnsRcode;
}

fn openDriver(protocol: Protocol, port: u16, timeout_ms: u32) !runtime.client_mod.async_driver.AsyncDriver {
    const h2_alpn = [_][]const u8{"h2"};
    return runtime.client_factory.createAsyncDriver(std.testing.io, std.testing.allocator, .{
        .protocol = protocol,
        .request_capacity = 4,
        .address = "127.0.0.1",
        .port = port,
        .tls_config = .{
            .insecure_skip_verify = true,
            .min_version = if (protocol == .doh2) .tls_1_2 else .tls_1_3,
            .alpn_protocols = if (protocol == .doh2) h2_alpn[0..] else null,
        },
        .timeout_ms = timeout_ms,
    });
}

fn queryOnDriver(
    driver: runtime.client_mod.async_driver.AsyncDriver,
    qname: []const u8,
    expected_rcode: u4,
    id: u16,
    timeout_ms: u32,
    token: runtime.client_mod.async_driver.QueryToken,
    request_id: [8]u8,
) !void {
    const allocator = std.testing.allocator;
    const query = try runtime.buildDnsQuery(allocator, id, qname, 1);
    defer allocator.free(query);

    const resp = try async_query.query(driver, query, allocator, timeout_ms, token, request_id);
    defer allocator.free(resp);
    try expectDnsRcode(resp, expected_rcode, query);
}

fn querySingleExpectRcode(protocol: Protocol, port: u16, qname: []const u8, expected_rcode: u4, id: u16, timeout_ms: u32) !void {
    var driver = try openDriver(protocol, port, timeout_ms);
    defer driver.deinit();
    try queryOnDriver(driver, qname, expected_rcode, id, timeout_ms, 1, "E2EQ0001".*);
}

fn queryTwiceExpectRcode(
    protocol: Protocol,
    port: u16,
    first_qname: []const u8,
    second_qname: []const u8,
    expected_rcode: u4,
    first_id: u16,
    second_id: u16,
) !void {
    var driver = try openDriver(protocol, port, 5000);
    defer driver.deinit();
    try queryOnDriver(driver, first_qname, expected_rcode, first_id, 5000, 1, "E2EQ0001".*);
    try queryOnDriver(driver, second_qname, expected_rcode, second_id, 5000, 2, "E2EQ0002".*);
}

fn queryManyExpectRcode(
    protocol: Protocol,
    prefix: [4]u8,
    port: u16,
    qname_prefix: []const u8,
    count: usize,
    expected_rcode: u4,
    base_id: u16,
) !void {
    const allocator = std.testing.allocator;
    var driver = try openDriver(protocol, port, 5000);
    defer driver.deinit();

    for (0..count) |i| {
        const qname = try allocator.print("{s}-{d}.listener.1lan", .{ qname_prefix, i });
        defer allocator.free(qname);
        const request_id = [8]u8{
            prefix[0],
            prefix[1],
            prefix[2],
            prefix[3],
            @truncate(i >> 24),
            @truncate(i >> 16),
            @truncate(i >> 8),
            @truncate(i),
        };
        try queryOnDriver(driver, qname, expected_rcode, base_id + @as(u16, @intCast(i)), 5000, @intCast(i + 1), request_id);
    }
}

pub fn queryDnsOverDohH2ExpectRcode(port: u16, qname: []const u8, expected_rcode: u4, id: u16) !void {
    return querySingleExpectRcode(.doh2, port, qname, expected_rcode, id, 2000);
}

pub fn queryDnsOverDoh3ExpectRcode(port: u16, qname: []const u8, expected_rcode: u4, id: u16) !void {
    return querySingleExpectRcode(.doh3, port, qname, expected_rcode, id, 5000);
}

pub fn queryDnsOverDoh3TwiceExpectRcode(port: u16, first_qname: []const u8, second_qname: []const u8, expected_rcode: u4, first_id: u16, second_id: u16) !void {
    return queryTwiceExpectRcode(.doh3, port, first_qname, second_qname, expected_rcode, first_id, second_id);
}

pub fn queryDnsOverDoh3ManyExpectRcode(port: u16, qname_prefix: []const u8, count: usize, expected_rcode: u4, base_id: u16) !void {
    return queryManyExpectRcode(.doh3, "DOH3".*, port, qname_prefix, count, expected_rcode, base_id);
}

pub fn queryDnsOverDoqExpectRcode(port: u16, qname: []const u8, expected_rcode: u4, id: u16) !void {
    return querySingleExpectRcode(.doq, port, qname, expected_rcode, id, 5000);
}

pub fn queryDnsOverDoqTwiceExpectRcode(port: u16, first_qname: []const u8, second_qname: []const u8, expected_rcode: u4, first_id: u16, second_id: u16) !void {
    return queryTwiceExpectRcode(.doq, port, first_qname, second_qname, expected_rcode, first_id, second_id);
}

pub fn queryDnsOverDoqManyExpectRcode(port: u16, qname_prefix: []const u8, count: usize, expected_rcode: u4, base_id: u16) !void {
    return queryManyExpectRcode(.doq, "DOQS".*, port, qname_prefix, count, expected_rcode, base_id);
}
