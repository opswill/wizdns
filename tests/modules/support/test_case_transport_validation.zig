// Case assertions reject malformed or unrelated DNS replies and misspelled fixture fields.
const std = @import("std");
const dns = @import("wizdns").wire.dns;
const transport = @import("../../cases/support/case_transport.zig");
const spec = @import("../../cases/support/case_spec.zig");

test "support: case responses must match the complete original query" {
    const allocator = std.testing.allocator;
    const query: spec.Query = .{ .qname = "case.validation.test" };
    const request = try @import("../../support/dns/dns_helpers.zig").buildDnsQuery(allocator, 0xCA01, query.qname, query.qtype);
    defer allocator.free(request);
    const response = try dns.buildHostsResponse(request, &.{"1.2.3.4"}, 1, allocator);
    defer allocator.free(response);
    try transport.assertResponseMatches(query, .{ .answer_ip = "1.2.3.4", .answer_ttl = 600 }, request, response);
    for ([_]usize{ 0, 2, 13, request.len - 3, request.len - 1 }) |offset| {
        response[offset] ^= if (offset == 2) @as(u8, 0x80) else 1;
        defer response[offset] ^= if (offset == 2) @as(u8, 0x80) else 1;
        try std.testing.expectError(error.InvalidDnsResponse, transport.assertResponseMatches(query, .{}, request, response));
    }
    const extra = try std.mem.concat(allocator, u8, &.{ response, "extra" });
    defer allocator.free(extra);
    try std.testing.expectError(error.InvalidDnsResponse, transport.assertResponseMatches(query, .{}, request, extra));

    var builder = dns.edns.EdnsOptBuilder.init(allocator);
    defer builder.deinit();
    var opt = try builder.build();
    defer opt.deinitOwned(allocator);
    opt.extended_rcode = 1;
    const extended = try dns.modifyEdns(response, &opt, allocator);
    defer allocator.free(extended);
    try transport.assertResponseMatches(query, .{ .rcode = 16 }, request, extended);
}

test "support: case schemas reject unknown query and expectation fields" {
    try std.testing.expectError(error.UnknownField, spec.parseJson(spec.QueryList, std.testing.allocator, "{\"queries\":[{\"qname\":\"case.test\",\"timout_ms\":1}]}"));
    try std.testing.expectError(error.UnknownField, spec.parseJson(spec.ExpectList, std.testing.allocator, "{\"expect\":[{\"answer_ips\":\"1.2.3.4\"}]}"));
}

test "support: resource observation exposes DNS rejection and transport timeout without replay" {
    const fixtures = @import("../../support/scenario_fixtures.zig");
    const observe = @import("../../cases/support/resource_observation.zig").waitForAnswerIp;
    var server: fixtures.CountingUdpServer = .{};
    try server.init(0, .{ .reject = .{ .rcode = 3 } });
    defer server.deinit();
    try std.testing.expectError(error.UnexpectedDnsRcode, observe(server.port, "rejected.resource.test", "1.2.3.4", 5000));
    try std.testing.expectEqual(@as(u32, 1), server.queryCount());
    server.setBehavior(.no_response);
    try std.testing.expectError(error.Timeout, observe(server.port, "timeout.resource.test", "1.2.3.4", 100));
    server.deinit();
    try std.testing.expectEqual(@as(u32, 2), server.queryCount());
}
