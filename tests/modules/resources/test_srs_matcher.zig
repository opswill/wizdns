// Resources srs matcher tests.

const std = @import("std");
const ti = @import("wizdns").internals;

const domain_list = ti.resources.format.domain_list;
const adguard = ti.resources.format.adguard;
const matcher_mod = ti.resources.query.matcher;
const types = @import("wizdns").resources.types;

test "resources.query.matcher: exact and suffix matches cross bitmap sampling boundaries" {
    const allocator = std.testing.allocator;
    var name_storage: [128][64]u8 = undefined;
    var rule_storage: [128][80]u8 = undefined;
    var names: [128][]const u8 = undefined;
    var rules: [128][]const u8 = undefined;
    for (&names, &rules, 0..) |*name, *rule, i| {
        name.* = try std.mem.print(&name_storage[i], "host{d}.branch{d}.example", .{ i, i % 17 });
        rule.* = try std.mem.print(&rule_storage[i], "||{s}^", .{name.*});
    }
    var exact = (try ti.resources.index.domain_builder.buildMatcher(allocator, &names, &.{})).?;
    defer exact.deinit(allocator);
    var suffix = (try ti.resources.index.adguard_builder.buildMatcher(allocator, &rules)).?;
    defer suffix.deinit(allocator);
    try std.testing.expect(exact.set.selects.len > 1 and suffix.set.selects.len > 1);
    try std.testing.expect(exact.set.ranks.len > 2 and suffix.set.ranks.len > 2);
    for (names) |name| {
        try std.testing.expect(exact.match(name));
        try std.testing.expect(suffix.match(name));
        var query_buffer: [128]u8 = undefined;
        const child = try std.mem.print(&query_buffer, "child.{s}", .{name});
        try std.testing.expect(!exact.match(child));
        try std.testing.expect(suffix.match(child));
        const unrelated = try std.mem.print(&query_buffer, "other{s}", .{name});
        try std.testing.expect(!exact.match(unrelated));
        try std.testing.expect(!suffix.match(unrelated));
    }
}

fn buildDomainMatcherAndDeinit(allocator: std.mem.Allocator) !void {
    var matcher = (try ti.resources.index.domain_builder.buildMatcher(allocator, &.{ "example.com", "example.com", "unit.test" }, &.{})).?;
    matcher.deinit(allocator);
}

fn buildAdguardMatcherAndDeinit(allocator: std.mem.Allocator) !void {
    var matcher = (try ti.resources.index.adguard_builder.buildMatcher(allocator, &.{ "||ads.example^", "||ads.example^", "tracker.test" })).?;
    matcher.deinit(allocator);
}

fn matcherBackingBytes(matchers: anytype) u64 {
    var bytes: u64 = 0;
    for (matchers) |matcher| {
        bytes += @as(u64, @intCast(matcher.set.leaves.len * @sizeOf(u64)));
        bytes += @as(u64, @intCast(matcher.set.label_bitmap.len * @sizeOf(u64)));
        bytes += @as(u64, @intCast(matcher.set.labels.len * @sizeOf(u8)));
        bytes += @as(u64, @intCast(matcher.set.ranks.len * @sizeOf(i32)));
        bytes += @as(u64, @intCast(matcher.set.selects.len * @sizeOf(i32)));
    }
    return bytes;
}

test "resources.index: matcher builders release partial allocation state" {
    try std.testing.checkAllAllocationFailures(std.testing.allocator, buildDomainMatcherAndDeinit, .{});
    try std.testing.checkAllAllocationFailures(std.testing.allocator, buildAdguardMatcherAndDeinit, .{});
}

test "resources.query.matcher: cloned domain matcher preserves exact and wildcard matches" {
    const allocator = std.testing.allocator;

    var compiled = try domain_list.parseToMatcher(allocator,
        \\example.com
        \\*.unit.test
    );
    defer compiled.deinit(allocator);

    try std.testing.expect(compiled.matcher != null);
    const matcher = compiled.matcher.?;
    try std.testing.expect(matcher.match("example.com"));
    try std.testing.expect(matcher.match("api.unit.test"));
    try std.testing.expect(!matcher.match("other.test"));

    var cloned = try matcher_mod.cloneDomainMatcher(allocator, matcher);
    defer cloned.deinit(allocator);
    try std.testing.expect(cloned.match("example.com"));
    try std.testing.expect(cloned.match("api.unit.test"));
    try std.testing.expect(!cloned.match("other.test"));
}

test "resources.query.matcher: cloned adguard matcher preserves suffix semantics" {
    const allocator = std.testing.allocator;

    var compiled = try adguard.parseToMatcher(allocator,
        \\||ads.example^
        \\||tracker.unit^
    );
    defer compiled.deinit(allocator);

    try std.testing.expect(compiled.matcher != null);
    const matcher = compiled.matcher.?;
    try std.testing.expect(matcher.match("ads.example"));
    try std.testing.expect(matcher.match("api.tracker.unit"));
    try std.testing.expect(!matcher.match("example.org"));

    var cloned = try matcher_mod.cloneAdGuardMatcher(allocator, matcher);
    defer cloned.deinit(allocator);
    try std.testing.expect(cloned.match("ads.example"));
    try std.testing.expect(cloned.match("api.tracker.unit"));
    try std.testing.expect(!cloned.match("example.org"));
}

test "resources.types: estimated bytes includes succinct matcher backing arrays" {
    const allocator = std.testing.allocator;

    var data = try ti.resources.format.build_data.fromContent(allocator,
        \\example.com
        \\*.unit.test
        \\service.internal
    , .domain_list);
    defer data.data.deinit();

    try std.testing.expect(data.data == .sing_box);
    const snapshot_bytes = data.data.estimatedBytes();
    const breakdown = data.data.estimatedBreakdown();
    const s = data.data.sing_box;

    const backing_bytes = matcherBackingBytes(s.domain_matchers) +
        matcherBackingBytes(s.adguard_matchers) +
        matcherBackingBytes(s.adguard_exclude_matchers) +
        matcherBackingBytes(s.adguard_important_matchers) +
        matcherBackingBytes(s.adguard_important_exclude_matchers);
    try std.testing.expect(backing_bytes > 0);
    try std.testing.expect(snapshot_bytes >= backing_bytes);
    try std.testing.expectEqual(snapshot_bytes, breakdown.total());
    try std.testing.expect(breakdown.matcher_core_bytes > 0);
    try std.testing.expect(breakdown.matcher_index_bytes > 0);
}

test "resources.types: split addr ranges stores IPv4 compactly" {
    const allocator = std.testing.allocator;

    const v6_from = [_]u8{ 0x20, 0x01, 0x0d, 0xb8 } ++ @as([12]u8, @splat(0));
    const v6_to = [_]u8{ 0x20, 0x01, 0x0d, 0xb8 } ++ @as([12]u8, @splat(0xff));
    const ranges = [_]types.AddrRange{
        .{
            .family = 4,
            .from = [_]u8{ 1, 2, 3, 4 } ++ @as([12]u8, @splat(0)),
            .to = [_]u8{ 1, 2, 3, 255 } ++ @as([12]u8, @splat(0)),
        },
        .{
            .family = 4,
            .from = [_]u8{ 1, 2, 3, 0 } ++ @as([12]u8, @splat(0)),
            .to = [_]u8{ 1, 2, 3, 100 } ++ @as([12]u8, @splat(0)),
        },
        .{
            .family = 6,
            .from = v6_from,
            .to = v6_to,
        },
        .{
            .family = 4,
            .from = [_]u8{ 10, 0, 0, 1 } ++ @as([12]u8, @splat(0)),
            .to = [_]u8{ 10, 0, 0, 1 } ++ @as([12]u8, @splat(0)),
        },
    };

    const split = try types.splitAddrRanges(allocator, &ranges);
    defer allocator.free(split.v4);
    defer allocator.free(split.v6);

    try std.testing.expectEqual(@as(usize, 8), @sizeOf(types.AddrRangeV4));
    try std.testing.expectEqual(@as(usize, 32), @sizeOf(types.AddrRangeV6));
    try std.testing.expectEqual(@as(usize, 2), split.v4.len);
    try std.testing.expectEqual(@as(usize, 1), split.v6.len);
    try std.testing.expectEqual(@as(u32, 0x01020300), split.v4[0].from);
    try std.testing.expectEqual(@as(u32, 0x010203ff), split.v4[0].to);
    try std.testing.expectEqual(@as(u32, 0x0a000001), split.v4[1].from);
    try std.testing.expectEqualSlices(u8, &v6_from, &split.v6[0].from);
    try std.testing.expectEqualSlices(u8, &v6_to, &split.v6[0].to);
}

test "resources.types: split addr ranges rejects a reversed range" {
    const ranges = [_]types.AddrRange{.{
        .family = 4,
        .from = [_]u8{ 10, 0, 0, 2 } ++ @as([12]u8, @splat(0)),
        .to = [_]u8{ 10, 0, 0, 1 } ++ @as([12]u8, @splat(0)),
    }};
    try std.testing.expectError(error.InvalidFormat, types.splitAddrRanges(std.testing.allocator, &ranges));
}

test "resources.query.matcher: reverse traversal preserves wildcard consumption and name bounds" {
    const allocator = std.testing.allocator;
    var matcher = (try ti.resources.index.adguard_builder.buildMatcher(allocator, &.{ "|a*b*c.test^", "|needle" })).?;
    defer matcher.deinit(allocator);
    try std.testing.expect(matcher.match("abc.test"));
    try std.testing.expect(matcher.match("a123b456c.test"));
    try std.testing.expect(!matcher.match("xa123b456c.test"));
    try std.testing.expect(!matcher.match("a123c.test"));
    try std.testing.expect(matcher.match("needle.example"));
    const max_len = @import("wizdns").wire.dns.name.MAX_PRESENTATION_BYTES;
    const oversized = &@as([max_len]u8, @splat('a')) ++ "bc.test";
    try std.testing.expect(!matcher.match(oversized));
    var suffix = (try ti.resources.index.domain_builder.buildMatcher(allocator, &.{}, &.{"test"})).?;
    defer suffix.deinit(allocator);
    try std.testing.expect(suffix.match(oversized[oversized.len - max_len ..]));
    try std.testing.expect(!suffix.match(oversized));
}

test "resources.index: shared prefixes preserve terminal keys and exact bitmap lengths" {
    const a = std.testing.allocator;
    const names = [_][]const u8{ "aa.test", "a.test", "test", "a.test", "b.test" };
    var matcher = (try ti.resources.index.domain_builder.buildMatcher(a, &names, &.{})).?;
    defer matcher.deinit(a);
    for (names) |name| try std.testing.expect(matcher.match(name));
    try std.testing.expect(!matcher.match("ba.test"));
    try std.testing.expectEqual(8, matcher.set.labels.len);
    try std.testing.expectEqual(1, matcher.set.label_bitmap.len);
    try std.testing.expectEqual(1, matcher.set.leaves.len);
}

test "resources.index: adjacent LOUDS children cross words and stop at sibling labels" {
    const allocator = std.testing.allocator;
    const suffix = "abcdefghijklmnopqrstuvwxyzabcdefghij.example";
    const names = [_][]const u8{ "a." ++ suffix, "b." ++ suffix, "tail.b." ++ suffix };
    var domain = (try ti.resources.index.domain_builder.buildMatcher(allocator, &names, &.{})).?;
    defer domain.deinit(allocator);
    var ad = (try ti.resources.index.adguard_builder.buildMatcher(allocator, &.{ "|a." ++ suffix ++ "^", "|b." ++ suffix ++ "^", "|tail.b." ++ suffix ++ "^" })).?;
    defer ad.deinit(allocator);
    for (names) |name| {
        try std.testing.expect(domain.match(name));
        try std.testing.expect(ad.match(name));
    }
    for ([_][]const u8{ suffix, "c." ++ suffix, "tail.a." ++ suffix }) |name| {
        try std.testing.expect(!domain.match(name));
        try std.testing.expect(!ad.match(name));
    }
}

test "resources.index: IPv6 range bounds compare both halves in network order" {
    const wiz = @import("wizdns");
    var manager = try wiz.resources.ResourceManager.init(std.testing.io, std.testing.allocator, null);
    defer manager.deinit();
    try manager.addResource(.{
        .name = "v6",
        .type = .@"inline",
        .format = .addr_list,
        .source = .{ .@"inline" = .{ .data = &.{ "2001:db8::ff", "2001:db8::100", "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff" } } },
    });
    manager.freeze();
    const names = [_][]const u8{ "2001:db8::fe", "2001:db8::ff", "2001:db8::100", "2001:db8::101", "2001:db9::ff", "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff" };
    for (names, [_]bool{ false, true, true, false, false, true }) |name, expected| {
        const addr = try wiz.platform.compat.dns_resolve.parseIpLiteral(name, 0);
        try std.testing.expectEqual(expected, manager.isAddrInResource("v6", addr));
    }
}
