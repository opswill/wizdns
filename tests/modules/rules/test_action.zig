// Rules action tests.

const std = @import("std");
const ti = @import("wizdns").internals;

const types = @import("wizdns").config.types;
const action = ti.rules.action;
const dns = @import("wizdns").wire.dns;
const edns = dns.edns;

test "rules.action: parseRcode accepts names, numbers, and aliases" {
    try std.testing.expectEqual(@as(u8, 3), try action.parseRcode("NXDOMAIN"));
    try std.testing.expectEqual(@as(u8, 5), try action.parseRcode(" 5 "));
    try std.testing.expectEqual(@as(u8, 0), try action.parseRcode("NODATA"));
    try std.testing.expectEqual(@as(u8, 12), try action.parseRcode("RESERVED12"));
    try std.testing.expectEqual(@as(u8, 15), try action.parseRcode("RCODE15"));
    try std.testing.expectEqual(@as(u8, 12), try action.parseRcode("  rcode12  "));
}

test "rules.action: parseRcode rejects invalid values" {
    try std.testing.expectError(error.InvalidRcode, action.parseRcode("16"));
    try std.testing.expectError(error.InvalidRcode, action.parseRcode("NOPE"));
}

const buildDnsQuery = @import("../../support/dns/dns_helpers.zig").buildDnsQuery;

fn buildQueryWithEcs(allocator: std.mem.Allocator, id: u16, qname: []const u8, qtype: u16, cidr: []const u8) ![]u8 {
    const base = try buildDnsQuery(allocator, id, qname, qtype);
    defer allocator.free(base);

    var builder = edns.EdnsOptBuilder.init(allocator);
    defer builder.deinit();

    var ecs_opt = try edns.EcsOption.fromCidr(cidr, allocator);
    defer allocator.free(ecs_opt.address);
    try builder.setEcs(&ecs_opt);

    const built = try builder.build();
    defer {
        var owned = built;
        owned.deinitOwned(allocator);
    }

    return try dns.modifyEdns(base, &built, allocator);
}

fn buildQueryWithEmptyEdns(allocator: std.mem.Allocator, id: u16, qname: []const u8, qtype: u16) ![]u8 {
    const base = try buildDnsQuery(allocator, id, qname, qtype);
    defer allocator.free(base);

    var builder = edns.EdnsOptBuilder.init(allocator);
    defer builder.deinit();
    const built = try builder.build();
    defer built.deinitOwned(allocator);
    return dns.modifyEdns(base, &built, allocator);
}

test "rules.action: executeModifyAction with empty modify returns null" {
    const allocator = std.testing.allocator;

    const q = try buildDnsQuery(allocator, 0x1234, "example.com", 1);
    defer allocator.free(q);

    var ctx = action.ModifyContext{
        .dns_packet = q,
        .edns_opt = null,
        .allocator = allocator,
        .request_id = "rid",
    };

    const modify_action = types.ModifyAction{};
    const res = try action.executeModifyAction(&modify_action, &ctx);
    try std.testing.expect(res == null);
}

test "rules.action: executeModifyAction replaces response address" {
    const allocator = std.testing.allocator;
    const query = try buildDnsQuery(allocator, 0x1234, "example.com", 1);
    defer allocator.free(query);
    const response = try dns.buildHostsResponse(query, &.{"1.2.3.4"}, 1, allocator);
    defer allocator.free(response);

    var ctx = action.ModifyContext{
        .dns_packet = response,
        .edns_opt = null,
        .allocator = allocator,
        .request_id = "rid",
    };

    const modify_action = types.ModifyAction{
        .set = .{ .rdata = .{ .addr = &.{"5.6.7.8"} } },
    };
    const modified = (try action.executeModifyAction(&modify_action, &ctx)) orelse return error.TestUnexpectedResult;
    defer allocator.free(modified);

    const header = try dns.parseHeader(modified);
    try std.testing.expectEqual(@as(u16, 0x1234), header.id);
    try std.testing.expectEqual(@as(u1, 1), header.qr);
    try std.testing.expectEqual(@as(u16, 1), header.qdcount);
    try std.testing.expectEqual(@as(u16, 1), header.ancount);
    var position: usize = 12;
    _ = try dns.wire_scan.scanQuestion(modified, &position);
    const answer = try dns.parseResourceRecord(modified, &position, allocator);
    defer allocator.free(answer.name);
    try std.testing.expectEqualStrings("example.com", answer.name);
    try std.testing.expectEqual(@as(u16, 1), answer.rtype);
    try std.testing.expectEqualSlices(u8, &.{ 5, 6, 7, 8 }, answer.rdata);
}

test "rules.action: switch dispatcher batches ECS remove and set" {
    const allocator = std.testing.allocator;

    const q = try buildQueryWithEcs(allocator, 0x2345, "example.com", 1, "9.8.7.0/24");
    defer allocator.free(q);

    const parsed_edns = (try edns.parseEdnsFromPacket(q, allocator)) orelse return error.TestUnexpectedResult;
    defer {
        var owned = parsed_edns;
        owned.deinitView(allocator);
    }

    var ctx = action.ModifyContext{
        .dns_packet = q,
        .edns_opt = parsed_edns,
        .allocator = allocator,
        .request_id = "rid",
    };

    // Bypass configuration validation to exercise conflicting actions directly.
    const modify_action = types.ModifyAction{
        .set = .{ .edns = .{ .ecs = "1.2.3.0/24" } },
        .remove = .{ .edns_ecs = true },
    };

    const res = try action.executeModifyAction(&modify_action, &ctx);
    defer if (res) |pkt| allocator.free(pkt);
    try std.testing.expect(res != null);

    const parsed_after = (try edns.parseEdnsFromPacket(res.?, allocator)) orelse return error.TestUnexpectedResult;
    defer {
        var owned = parsed_after;
        owned.deinitView(allocator);
    }

    const ecs_rr = edns.findEdnsOption(&parsed_after, .CLIENT_SUBNET) orelse return error.TestUnexpectedResult;
    const ecs_parsed = try edns.EcsOption.parse(ecs_rr.data);
    try std.testing.expectEqual(@as(u16, 1), ecs_parsed.family);
    try std.testing.expectEqual(@as(u8, 24), ecs_parsed.source_prefix_length);
    try std.testing.expectEqualSlices(u8, &[_]u8{ 1, 2, 3 }, ecs_parsed.address);
}

test "rules.action: removing absent ECS leaves the request unchanged" {
    const allocator = std.testing.allocator;
    const modify_action = types.ModifyAction{ .remove = .{ .edns_ecs = true } };

    const without_edns = try buildDnsQuery(allocator, 0x3456, "example.com", 1);
    defer allocator.free(without_edns);
    var without_edns_ctx = action.ModifyContext{
        .dns_packet = without_edns,
        .edns_opt = null,
        .allocator = allocator,
        .request_id = "rid",
    };
    try std.testing.expect((try action.executeModifyAction(&modify_action, &without_edns_ctx)) == null);

    const empty_edns = try buildQueryWithEmptyEdns(allocator, 0x4567, "example.com", 1);
    defer allocator.free(empty_edns);
    const parsed_empty = (try edns.parseEdnsFromPacket(empty_edns, allocator)) orelse return error.TestUnexpectedResult;
    defer parsed_empty.deinitView(allocator);
    var empty_edns_ctx = action.ModifyContext{
        .dns_packet = empty_edns,
        .edns_opt = parsed_empty,
        .allocator = allocator,
        .request_id = "rid",
    };
    try std.testing.expect((try action.executeModifyAction(&modify_action, &empty_edns_ctx)) == null);
}

test "rules.action: removing present ECS removes the option" {
    const allocator = std.testing.allocator;
    const query = try buildQueryWithEcs(allocator, 0x5678, "example.com", 1, "9.8.7.0/24");
    defer allocator.free(query);
    const parsed = (try edns.parseEdnsFromPacket(query, allocator)) orelse return error.TestUnexpectedResult;
    defer parsed.deinitView(allocator);

    var ctx = action.ModifyContext{
        .dns_packet = query,
        .edns_opt = parsed,
        .allocator = allocator,
        .request_id = "rid",
    };
    const modify_action = types.ModifyAction{ .remove = .{ .edns_ecs = true } };
    const result = (try action.executeModifyAction(&modify_action, &ctx)) orelse return error.TestUnexpectedResult;
    defer allocator.free(result);

    const parsed_after = (try edns.parseEdnsFromPacket(result, allocator)) orelse return error.TestUnexpectedResult;
    defer parsed_after.deinitView(allocator);
    try std.testing.expect(edns.findEdnsOption(&parsed_after, .CLIENT_SUBNET) == null);
}
