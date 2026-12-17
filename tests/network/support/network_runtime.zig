// Drives local canary queries with shared clients and complete production DNS validation.
const std = @import("std");
const wizdns = @import("wizdns");
const async_query = @import("../../support/dns/async_query.zig");
const udp_query = @import("../../support/dns/dns_query_client.zig");
const Protocol = wizdns.wire.dns_transport.Protocol;

pub fn query(protocol: Protocol, port: u16, qname: []const u8, expected_rcode: u16, id: u16, timeout_ms: u32) !void {
    const allocator = std.testing.allocator;
    const packet = try udp_query.buildDnsQuery(allocator, id, qname, 1);
    defer allocator.free(packet);
    const response = if (protocol == .udp)
        try udp_query.queryDnsOverUdpRaw(port, packet, timeout_ms, allocator)
    else blk: {
        const driver = try wizdns.internals.outbound.dns_client.client.createAsyncDriver(std.testing.io, allocator, .{
            .protocol = protocol,
            .request_capacity = 1,
            .address = "127.0.0.1",
            .port = port,
            .tls_config = if (protocol.requiresTLS()) .{
                .insecure_skip_verify = true,
                .min_version = if (protocol == .doq or protocol == .doh3) .tls_1_3 else .tls_1_2,
                .alpn_protocols = switch (protocol) {
                    .doh1 => &.{"http/1.1"},
                    .doh2 => &.{"h2"},
                    .doh3 => &.{"h3"},
                    else => null,
                },
            } else null,
            .timeout_ms = timeout_ms,
        });
        defer driver.deinit();
        break :blk try async_query.query(driver, packet, allocator, timeout_ms, 1, "NETW0001".*);
    };
    defer allocator.free(response);
    const validation = wizdns.wire.dns.response_validation;
    const rcode = try validation.validateResponseMatchesExpectation(response, try validation.queryExpectation(packet));
    if (rcode != expected_rcode) {
        std.debug.print("DNS response id={d}: expected rcode={d}, got rcode={d}\n", .{ id, expected_rcode, rcode });
        return error.UnexpectedDnsRcode;
    }
}
