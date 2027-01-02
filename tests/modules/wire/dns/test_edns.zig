// Wire edns tests.

const std = @import("std");
const wizdns = @import("wizdns");

const dns = wizdns.wire.dns;
const edns = dns.edns;
const buildDnsQuery = @import("../../../support/dns/dns_helpers.zig").buildDnsQuery;

fn removeAndTransferOptions(allocator: std.mem.Allocator) !void {
    const result = blk: {
        var builder = edns.EdnsOptBuilder.init(allocator);
        defer builder.deinit();
        for ([_]edns.OptionCode{ .PADDING, .NSID, .PADDING, .COOKIE, .PADDING }) |code| {
            try builder.addOption(code, try allocator.dupe(u8, "payload"));
        }
        builder.removeOption(.PADDING);
        const result = try builder.build();
        errdefer result.deinitOwned(allocator);
        try builder.addOption(.PADDING, try allocator.dupe(u8, "reused"));
        builder.removeOption(.PADDING);
        const empty = try builder.build();
        defer empty.deinitOwned(allocator);
        try std.testing.expectEqual(@as(usize, 0), empty.options.len);
        break :blk result;
    };
    defer result.deinitOwned(allocator);
    try std.testing.expectEqual(@as(usize, 2), result.options.len);
    try std.testing.expectEqual(edns.OptionCode.NSID, result.options[0].code);
    try std.testing.expectEqual(edns.OptionCode.COOKIE, result.options[1].code);
    for (result.options) |option| try std.testing.expectEqualStrings("payload", option.data);
}

test "wire.edns: removal preserves order and transfer survives builder reuse and allocation failure" {
    try std.testing.checkAllAllocationFailures(std.testing.allocator, removeAndTransferOptions, .{});
}

test "wire.dns.edns: modifyEdns + parseEdnsFromPacket + ECS" {
    const allocator = std.testing.allocator;

    const q = try buildDnsQuery(allocator, 0x1111, "example.com", 1);
    defer allocator.free(q);

    var b = edns.EdnsOptBuilder.init(allocator);
    defer b.deinit();

    b.udp_size = 1232;
    b.dnssec_ok = true;

    var ecs_opt = try edns.EcsOption.fromCidr("1.2.3.0/24", allocator);
    defer allocator.free(@constCast(ecs_opt.address));

    try b.setEcs(&ecs_opt);

    const built = try b.build();
    defer built.deinitOwned(allocator);

    const resp = try dns.modifyEdns(q, &built, allocator);
    defer allocator.free(resp);

    const summary = (try edns.parser.parseView(resp, null)).?;
    try std.testing.expect(summary.dnssec_ok and summary.udp_size == 1232 and summary.options.len == 0);
    const parsed = (try edns.parseEdnsFromPacket(resp, allocator)) orelse return error.TestUnexpectedResult;
    defer parsed.deinitView(allocator);

    try std.testing.expectEqual(@as(u16, 1232), parsed.udp_size);
    try std.testing.expectEqual(@as(?u16, 1232), try edns.udpPayloadSizeFromPacket(resp));
    try std.testing.expect(parsed.dnssec_ok);

    try std.testing.expect(edns.hasEdnsOption(&parsed, .CLIENT_SUBNET));

    const ecs_rr = edns.findEdnsOption(&parsed, .CLIENT_SUBNET) orelse return error.TestUnexpectedResult;
    const ecs_parsed = try edns.EcsOption.parse(ecs_rr.data);
    try std.testing.expectEqual(@as(u16, 1), ecs_parsed.family);
    try std.testing.expectEqual(@as(u8, 24), ecs_parsed.source_prefix_length);
    try std.testing.expectEqualSlices(u8, &[_]u8{ 1, 2, 3 }, ecs_parsed.address);
}

fn cloneEdnsOptions(allocator: std.mem.Allocator) !void {
    const q = try buildDnsQuery(allocator, 0x2222, "example.com", 1);
    defer allocator.free(q);

    var b1 = edns.EdnsOptBuilder.init(allocator);
    defer b1.deinit();
    b1.udp_size = 1232;
    b1.extended_rcode = 1;
    b1.version = 2;
    b1.dnssec_ok = true;
    b1.z = 3;

    var ecs1 = try edns.EcsOption.fromCidr("10.0.0.0/8", allocator);
    defer allocator.free(@constCast(ecs1.address));
    try b1.setEcs(&ecs1);

    const opt1 = try b1.build();
    defer opt1.deinitOwned(allocator);

    const with_edns = try dns.modifyEdns(q, &opt1, allocator);
    defer allocator.free(with_edns);

    const parsed = (try edns.parseEdnsFromPacket(with_edns, allocator)) orelse return error.TestUnexpectedResult;
    defer parsed.deinitView(allocator);

    var b2 = try edns.fromEdns(&parsed, allocator);
    defer b2.deinit();

    const opt2 = try b2.build();
    defer opt2.deinitOwned(allocator);

    try std.testing.expectEqual(@as(u16, 1232), opt2.udp_size);
    try std.testing.expectEqual(@as(u8, 1), opt2.extended_rcode);
    try std.testing.expectEqual(@as(u8, 2), opt2.version);
    try std.testing.expect(opt2.dnssec_ok);
    try std.testing.expectEqual(@as(u15, 3), opt2.z);
    try std.testing.expectEqual(@as(usize, 1), opt2.options.len);
    try std.testing.expectEqual(edns.OptionCode.CLIENT_SUBNET, opt2.options[0].code);
    try std.testing.expectEqualSlices(u8, &.{ 0, 1, 8, 0, 10 }, opt2.options[0].data);
    try std.testing.expect(opt2.options[0].data.ptr != parsed.options[0].data.ptr);
}

test "wire.dns.edns: fromEdns clones metadata and owned options through allocation failure" {
    try std.testing.checkAllAllocationFailures(std.testing.allocator, cloneEdnsOptions, .{});
}

test "wire.dns.edns: modifyEdns can remove existing EDNS" {
    const allocator = std.testing.allocator;

    const q = try buildDnsQuery(allocator, 0x3333, "example.com", 1);
    defer allocator.free(q);

    var b = edns.EdnsOptBuilder.init(allocator);
    defer b.deinit();
    b.udp_size = 1232;

    const opt = try b.build();
    defer opt.deinitOwned(allocator);

    const with_edns = try dns.modifyEdns(q, &opt, allocator);
    defer allocator.free(with_edns);

    const parsed1 = (try edns.parseEdnsFromPacket(with_edns, allocator)) orelse return error.TestUnexpectedResult;
    defer parsed1.deinitView(allocator);

    const without_edns = try dns.modifyEdns(with_edns, null, allocator);
    defer allocator.free(without_edns);

    const hdr = try dns.parseHeader(without_edns);
    try std.testing.expectEqual(@as(u16, 0), hdr.arcount);
    try std.testing.expect((try edns.parseEdnsFromPacket(without_edns, allocator)) == null);
}

test "wire.dns.edns: builder rejects an oversized OPT without partial output" {
    const allocator = std.testing.allocator;
    const padding = try allocator.alloc(u8, std.math.maxInt(u16));

    var edns_builder = edns.EdnsOptBuilder.init(allocator);
    defer edns_builder.deinit();
    try edns_builder.addOption(.PADDING, padding);

    const opt = try edns_builder.build();
    defer opt.deinitOwned(allocator);

    var packet_builder = dns.DnsPacketBuilder.init(allocator);
    defer packet_builder.deinit();
    try std.testing.expectError(error.PayloadTooLarge, packet_builder.addEdnsOpt(&opt));
    try std.testing.expectEqual(@as(usize, 0), packet_builder.sections.items.len);
}

test "wire.dns.edns: ECS CIDR masks non-octet host bits" {
    const allocator = std.testing.allocator;

    const ipv4 = try edns.EcsOption.fromCidr("1.2.255.255/17", allocator);
    defer allocator.free(@constCast(ipv4.address));
    try std.testing.expectEqual(@as(u16, 1), ipv4.family);
    try std.testing.expectEqual(@as(u8, 17), ipv4.source_prefix_length);
    try std.testing.expectEqualSlices(u8, &[_]u8{ 1, 2, 128 }, ipv4.address);

    const ipv6 = try edns.EcsOption.fromCidr("2001:db8:ffff::/33", allocator);
    defer allocator.free(@constCast(ipv6.address));
    try std.testing.expectEqual(@as(u16, 2), ipv6.family);
    try std.testing.expectEqual(@as(u8, 33), ipv6.source_prefix_length);
    try std.testing.expectEqualSlices(u8, &[_]u8{ 0x20, 0x01, 0x0d, 0xb8, 0x80 }, ipv6.address);
}

test "wire.edns: ECS parser rejects invalid prefixes and address lengths" {
    try std.testing.expectError(error.InvalidPrefixLength, edns.EcsOption.parse(&.{ 0, 1, 255, 0 }));
    try std.testing.expectError(error.InvalidPrefixLength, edns.EcsOption.parse(&.{ 0, 2, 0, 129 }));
    try std.testing.expectError(error.TruncatedEcsData, edns.EcsOption.parse(&.{ 0, 1, 24, 0, 1, 2 }));
    try std.testing.expectError(error.InvalidEcsData, edns.EcsOption.parse(&.{ 0, 1, 8, 0, 1, 2 }));
}

fn appendMalformedOpt(allocator: std.mem.Allocator, base: []const u8, opt_name: []const u8, rdata: []const u8) ![]u8 {
    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(allocator);

    try out.appendSlice(allocator, base);
    std.mem.writeInt(u16, out.items[10..12], 1, .big);
    try out.appendSlice(allocator, opt_name);

    var fixed: [10]u8 = undefined;
    std.mem.writeInt(u16, fixed[0..2], 41, .big);
    std.mem.writeInt(u16, fixed[2..4], 1232, .big);
    std.mem.writeInt(u32, fixed[4..8], 0, .big);
    std.mem.writeInt(u16, fixed[8..10], @intCast(rdata.len), .big);
    try out.appendSlice(allocator, fixed[0..]);
    try out.appendSlice(allocator, rdata);

    return try out.toOwnedSlice(allocator);
}

fn appendOptRecord(out: *std.ArrayList(u8), allocator: std.mem.Allocator, opt_name: []const u8, udp_size: u16, rdata: []const u8) !void {
    try out.appendSlice(allocator, opt_name);
    var fixed: [10]u8 = undefined;
    std.mem.writeInt(u16, fixed[0..2], 41, .big);
    std.mem.writeInt(u16, fixed[2..4], udp_size, .big);
    std.mem.writeInt(u32, fixed[4..8], 0, .big);
    std.mem.writeInt(u16, fixed[8..10], @intCast(rdata.len), .big);
    try out.appendSlice(allocator, fixed[0..]);
    try out.appendSlice(allocator, rdata);
}

fn appendAdditionalARecord(out: *std.ArrayList(u8), allocator: std.mem.Allocator) !void {
    try out.append(allocator, 0);
    var fixed: [10]u8 = undefined;
    std.mem.writeInt(u16, fixed[0..2], 1, .big);
    std.mem.writeInt(u16, fixed[2..4], 1, .big);
    std.mem.writeInt(u32, fixed[4..8], 60, .big);
    std.mem.writeInt(u16, fixed[8..10], 4, .big);
    try out.appendSlice(allocator, fixed[0..]);
    try out.appendSlice(allocator, &[_]u8{ 1, 2, 3, 4 });
}

test "wire.dns.edns: OPT name must be root" {
    const allocator = std.testing.allocator;

    const q = try buildDnsQuery(allocator, 0x4444, "example.com", 1);
    defer allocator.free(q);

    const malformed = try appendMalformedOpt(allocator, q, &[_]u8{ 0xc0, 0x0c }, &.{});
    defer allocator.free(malformed);

    try std.testing.expectError(error.InvalidEdnsOptName, edns.parseEdnsFromPacket(malformed, allocator));
}

test "wire.dns.edns: truncated option fails instead of partial parse" {
    const allocator = std.testing.allocator;

    const q = try buildDnsQuery(allocator, 0x5555, "example.com", 1);
    defer allocator.free(q);

    const truncated = try appendMalformedOpt(
        allocator,
        q,
        &[_]u8{0},
        &[_]u8{ 0x00, 0x08, 0x00, 0x04, 0x01 },
    );
    defer allocator.free(truncated);

    try std.testing.expectError(error.PacketTooShort, edns.parseEdnsFromPacket(truncated, allocator));
    try std.testing.expectError(error.PacketTooShort, edns.udpPayloadSizeFromPacket(truncated));
}

test "wire.dns.edns: duplicate OPT records are rejected" {
    const allocator = std.testing.allocator;

    const q = try buildDnsQuery(allocator, 0x6666, "example.com", 1);
    defer allocator.free(q);

    var out: std.ArrayList(u8) = .empty;
    defer out.deinit(allocator);
    try out.appendSlice(allocator, q);
    std.mem.writeInt(u16, out.items[10..12], 2, .big);
    try appendOptRecord(&out, allocator, &[_]u8{0}, 1232, &.{});
    try appendOptRecord(&out, allocator, &[_]u8{0}, 1400, &.{});

    try std.testing.expectError(error.DuplicateEdnsOpt, edns.parseEdnsFromPacket(out.items, allocator));
}

test "wire.dns.edns: parser skips non-OPT additional before OPT" {
    const allocator = std.testing.allocator;

    const q = try buildDnsQuery(allocator, 0x7777, "example.com", 1);
    defer allocator.free(q);

    var out: std.ArrayList(u8) = .empty;
    defer out.deinit(allocator);
    try out.appendSlice(allocator, q);
    std.mem.writeInt(u16, out.items[10..12], 2, .big);
    try appendAdditionalARecord(&out, allocator);
    try appendOptRecord(&out, allocator, &[_]u8{0}, 1400, &.{});

    const parsed = (try edns.parseEdnsFromPacket(out.items, allocator)) orelse return error.TestUnexpectedResult;
    defer parsed.deinitView(allocator);
    try std.testing.expectEqual(@as(u16, 1400), parsed.udp_size);
}

fn copyEdnsOptions(allocator: std.mem.Allocator) !void {
    const option: edns.EdnsOption = .{ .code = .NSID, .data = "id" };
    var options: [16]edns.EdnsOption = @splat(option);
    for ([_]bool{ true, false }) |raw| {
        var builder = try edns.fromEdns(&.{
            .raw_options = if (raw) "\x00\x0c\x00\x01X" else &.{},
            .options = &options,
            .udp_size = 1232,
            .extended_rcode = 0,
            .version = 0,
            .dnssec_ok = false,
            .z = 0,
        }, allocator);
        defer builder.deinit();
        const copy = try builder.build();
        defer copy.deinitOwned(allocator);
        try std.testing.expectEqual(options.len + @as(usize, @intFromBool(raw)), copy.options.len);
        if (raw) try std.testing.expectEqualStrings("X", copy.options[0].data);
        for (copy.options[@intFromBool(raw)..]) |item| {
            try std.testing.expectEqualStrings(option.data, item.data);
            try std.testing.expect(item.data.ptr != option.data.ptr);
        }
    }
}

test "wire.edns: fromEdns releases raw and materialized option copies on every allocation failure" {
    try std.testing.checkAllAllocationFailures(std.testing.allocator, copyEdnsOptions, .{});
}
