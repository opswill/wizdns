// Resource format parsing, ownership, and matching regressions.

const std = @import("std");

const ti = @import("wizdns").internals;
const formats = ti.resources.format;
const hosts = formats.hosts;
const build_data = formats.build_data;
const sing_box = formats.sing_box;
const sing_box_match = formats.sing_box_match;

const dns_resolve = @import("wizdns").platform.compat.dns_resolve;

fn parseAndDeinit(allocator: std.mem.Allocator, content: []const u8, format: @import("wizdns").resources.types.ResourceFormat) !void {
    var result = try build_data.fromContent(allocator, content, format);
    result.data.deinit();
}

fn buildFromReleasedSource(allocator: std.mem.Allocator, content: []const u8, format: @import("wizdns").resources.types.ResourceFormat) !build_data.Result {
    const copy = try std.testing.allocator.dupe(u8, content);
    defer std.testing.allocator.free(copy);
    defer @memset(copy, 0);
    return build_data.fromContent(allocator, copy, format);
}

fn expectSnapshotMatch(result: *const build_data.Result, format: @import("wizdns").resources.types.ResourceFormat) !void {
    const matched = switch (format) {
        .domain_list, .adguard => blk: {
            try std.testing.expect(try sing_box_match.match(&result.data, "regex.example"));
            break :blk try sing_box_match.match(&result.data, "example.com");
        },
        .addr_list, .sing_box => sing_box_match.matchAddr(&result.data, dns_resolve.initIp4(.{ 1, 2, 3, 4 }, 0)),
        .hosts => hosts.hasMatch(&result.data, "example.com", 1),
        .zone_file => try formats.zone_file.match(&result.data, "example.com"),
    };
    try std.testing.expect(matched);
}

test "resource snapshots own their source and release build scratch across replacement" {
    const Format = @import("wizdns").resources.types.ResourceFormat;
    const samples = [_]struct { format: Format, content: []const u8 }{
        .{ .format = .domain_list, .content = "example.com.\nExample.COM\n/regex\\.example/\n" },
        .{ .format = .adguard, .content = "||example.com^\n||example.com^\n/regex\\.example/\n@@||allow.example^\n" },
        .{ .format = .addr_list, .content = "1.2.3.0/24\n1.2.3.4\n2001:db8::/32\n" },
        .{ .format = .hosts, .content = "1.2.3.4 example.com alias.example\n2001:db8::1 v6.example\n" },
        .{ .format = .zone_file, .content = "$ORIGIN example.com.\n$TTL 60\n@ IN A 1.2.3.4\nwww IN CNAME @\n" },
        .{ .format = .sing_box, .content = &flat_addr_srs },
    };
    for (samples) |sample| {
        var counting = std.testing.FailingAllocator.init(std.testing.allocator, .{});
        const allocator = counting.allocator();
        {
            var current = try buildFromReleasedSource(allocator, sample.content, sample.format);
            defer current.data.deinit();
            const retained = counting.allocated_bytes - counting.freed_bytes;
            try std.testing.expect(retained > 0);
            try expectSnapshotMatch(&current, sample.format);
            for (0..3) |_| {
                var replacement = try buildFromReleasedSource(allocator, sample.content, sample.format);
                var replacement_owned = true;
                defer if (replacement_owned) replacement.data.deinit();
                try std.testing.expectEqual(retained * 2, counting.allocated_bytes - counting.freed_bytes);
                try expectSnapshotMatch(&current, sample.format);
                try expectSnapshotMatch(&replacement, sample.format);
                current.data.deinit();
                current = replacement;
                replacement_owned = false;
                try std.testing.expectEqual(retained, counting.allocated_bytes - counting.freed_bytes);
            }
        }
        try std.testing.expectEqual(@as(usize, 0), counting.allocated_bytes - counting.freed_bytes);
    }
}

test "resource regex storage includes compiled native code across formats" {
    const Format = @import("wizdns").resources.types.ResourceFormat;
    const samples = [_]struct { format: Format, content: []const u8 }{
        .{ .format = .domain_list, .content = "/^regex[.]example$/\n" },
        .{ .format = .adguard, .content = "/^regex[.]example$/\n" },
        .{ .format = .sing_box, .content = &flat_regex_srs },
    };
    for (samples) |sample| {
        var data = try buildFromReleasedSource(std.testing.allocator, sample.content, sample.format);
        defer data.data.deinit();
        const bytes = data.data.estimatedBreakdown();
        try std.testing.expect(bytes.regex_bytes > "^regex[.]example$".len);
        try std.testing.expect(try sing_box_match.match(&data.data, "regex.example"));
        try std.testing.expectEqual(bytes.regex_bytes, data.data.estimatedBreakdown().regex_bytes);
    }
}

// Regenerate with zig run tests/tools/gen_srs_vectors.zig
const flat_regex_srs = [_]u8{ 0x53, 0x52, 0x53, 0x01, 0x78, 0x9C, 0x63, 0x64, 0x60, 0x61, 0x14, 0x8C, 0x2B, 0x4A, 0x4D, 0x4F, 0xAD, 0x88, 0xD6, 0x8B, 0x4D, 0xAD, 0x48, 0xCC, 0x2D, 0xC8, 0x49, 0x55, 0xF9, 0xCF, 0x00, 0x00, 0x4C, 0x3C, 0x07, 0x86 };
const flat_addr_srs = [_]u8{ 0x53, 0x52, 0x53, 0x01, 0x78, 0xDA, 0x63, 0x64, 0x60, 0x63, 0x64, 0x80, 0x00, 0x46, 0x16, 0x46, 0x26, 0x66, 0x16, 0x30, 0xF1, 0x9F, 0x01, 0x00, 0x03, 0xA2, 0x01, 0x25 };

test "addr_list rejects JSON" {
    const allocator = std.testing.allocator;
    try std.testing.expectError(error.InvalidFormat, build_data.fromContent(allocator, "{\"a\":1}", .addr_list));
}

test "addr_list compiles IPv4 and CIDR" {
    const allocator = std.testing.allocator;

    const content =
        \\# comment
        \\1.2.3.4
        \\10.0.0.0/8
    ;

    var result = try build_data.fromContent(allocator, content, .addr_list);
    defer result.data.deinit();
    try std.testing.expect(result.compiled_to_srs);
    try std.testing.expect(sing_box_match.matchAddr(&result.data, try dns_resolve.parseIpLiteral("1.2.3.4", 0)));
    try std.testing.expect(sing_box_match.matchAddr(&result.data, try dns_resolve.parseIpLiteral("10.1.2.3", 0)));
}

test "addr_list merges adjacent ranges" {
    var result = try build_data.fromContent(
        std.testing.allocator,
        "192.0.2.128/25\n192.0.2.0/25\n2001:db8::/65\n2001:db8:0:0:8000::/65\n",
        .addr_list,
    );
    defer result.data.deinit();

    try std.testing.expectEqual(@as(usize, 1), result.data.sing_box.addr_ranges_v4.len);
    try std.testing.expectEqual(@as(usize, 1), result.data.sing_box.addr_ranges_v6.len);
}

test "addr_list merges full address spaces with maximum endpoints" {
    var result = try build_data.fromContent(
        std.testing.allocator,
        "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff/128\n255.255.255.255/32\n::/0\n0.0.0.0/0\n",
        .addr_list,
    );
    defer result.data.deinit();

    try std.testing.expectEqual(1, result.data.sing_box.addr_ranges_v4.len);
    try std.testing.expectEqual(1, result.data.sing_box.addr_ranges_v6.len);
    for ([_][]const u8{ "0.0.0.0", "255.255.255.255", "::", "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff" }) |ip| {
        try std.testing.expect(sing_box_match.matchAddr(&result.data, try dns_resolve.parseIpLiteral(ip, 0)));
    }
}

test "hosts rejects JSON" {
    const allocator = std.testing.allocator;
    try std.testing.expectError(error.InvalidFormat, hosts.parse(allocator, "{\"a\":1}"));
}

test "hosts parses and lookupAll" {
    const allocator = std.testing.allocator;

    const content =
        \\# hosts
        \\127.0.0.1 localhost localhost.localdomain
        \\::1 localhost
        \\192.168.1.1 router  # inline comment
    ;

    var data = try hosts.parse(allocator, content);
    defer data.deinit();

    const ips_any = (try hosts.lookupAll(&data, "LOCALHOST", null, allocator)) orelse return error.TestUnexpectedResult;
    defer allocator.free(ips_any);
    try std.testing.expectEqual(@as(usize, 2), ips_any.len);

    const ips_a = (try hosts.lookupAll(&data, "localhost", 1, allocator)) orelse return error.TestUnexpectedResult;
    defer allocator.free(ips_a);
    try std.testing.expectEqual(@as(usize, 1), ips_a.len);
    try std.testing.expectEqualStrings("127.0.0.1", ips_a[0]);

    const ips_aaaa = (try hosts.lookupAll(&data, "localhost", 28, allocator)) orelse return error.TestUnexpectedResult;
    defer allocator.free(ips_aaaa);
    try std.testing.expectEqual(@as(usize, 1), ips_aaaa.len);
    try std.testing.expectEqualStrings("::1", ips_aaaa[0]);

    try std.testing.expect((try hosts.lookupAll(&data, "notfound", null, allocator)) == null);
}

test "hosts canonicalizes absolute names and rejects invalid DNS names" {
    const allocator = std.testing.allocator;
    var data = try hosts.parse(allocator, "192.0.2.1 Example.COM.\n");
    defer data.deinit();

    const ips = (try hosts.lookupAll(&data, "EXAMPLE.COM.", 1, allocator)) orelse return error.TestUnexpectedResult;
    defer allocator.free(ips);
    try std.testing.expectEqualStrings("192.0.2.1", ips[0]);
    try std.testing.expect(hosts.hasMatch(&data, "example.com", 1));

    try std.testing.expectError(error.InvalidFormat, hosts.parse(allocator, "192.0.2.1 bad..example\n"));
    try std.testing.expectError(error.InvalidFormat, hosts.parse(allocator, "192.0.2.1 example.com..\n"));
}

test "hosts rejects an address without any hostname" {
    try std.testing.expectError(error.InvalidFormat, hosts.parse(std.testing.allocator, "127.0.0.1\n"));
}

test "domain_list rejects JSON" {
    const allocator = std.testing.allocator;
    try std.testing.expectError(error.InvalidFormat, build_data.fromContent(allocator, " { } ", .domain_list));
}

test "domain_list rejects IP address" {
    const allocator = std.testing.allocator;
    try std.testing.expectError(error.InvalidFormat, build_data.fromContent(allocator, "8.8.8.8\n", .domain_list));
}

test "domain_list rejects invalid regex in compiled path" {
    const allocator = std.testing.allocator;
    try std.testing.expectError(error.InvalidFormat, build_data.fromContent(allocator, "/[/\n", .domain_list));
}

test "domain_list treats regex match limit failures as non-match" {
    const allocator = std.testing.allocator;
    var result = try build_data.fromContent(allocator, "/(*LIMIT_MATCH=1)(a+)+$/\n", .domain_list);
    defer result.data.deinit();

    try std.testing.expect(!try sing_box_match.match(
        &result.data,
        "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaab",
    ));
}

test "domain_list compiled matcher is case insensitive" {
    const allocator = std.testing.allocator;

    var result = try build_data.fromContent(allocator, "Example.COM\n", .domain_list);
    defer result.data.deinit();
    try std.testing.expect(try sing_box_match.match(&result.data, "EXAMPLE.COM"));
}

test "domain_list canonicalizes absolute names and validates wildcards" {
    const allocator = std.testing.allocator;
    var result = try build_data.fromContent(allocator, "Example.COM.\n*.Suffix.TEST.\n", .domain_list);
    defer result.data.deinit();

    try std.testing.expect(try sing_box_match.match(&result.data, "example.com"));
    try std.testing.expect(try sing_box_match.match(&result.data, "api.suffix.test"));
    try std.testing.expect(try sing_box_match.match(&result.data, "API.SUFFIX.TEST."));
    try std.testing.expectError(error.InvalidFormat, build_data.fromContent(allocator, "bad..example\n", .domain_list));
    try std.testing.expectError(error.InvalidFormat, build_data.fromContent(allocator, "foo*bar.example\n", .domain_list));
}

test "addr_list match covers ipv4 and ipv6 cidr" {
    const allocator = std.testing.allocator;

    const content =
        \\# Test address list
        \\192.168.1.0/24
        \\10.0.0.1
        \\2001:db8::/32
        \\
    ;

    var result = try build_data.fromContent(allocator, content, .addr_list);
    defer result.data.deinit();

    const ip1 = try dns_resolve.parseIpLiteral("192.168.1.100", 0);
    try std.testing.expect(sing_box_match.matchAddr(&result.data, ip1));

    const ip2 = try dns_resolve.parseIpLiteral("10.0.0.1", 0);
    try std.testing.expect(sing_box_match.matchAddr(&result.data, ip2));

    const ip3 = try dns_resolve.parseIpLiteral("8.8.8.8", 0);
    try std.testing.expect(!sing_box_match.matchAddr(&result.data, ip3));

    const ip6_1 = try dns_resolve.parseIpLiteral("2001:db8::1", 0);
    try std.testing.expect(sing_box_match.matchAddr(&result.data, ip6_1));

    const ip6_2 = try dns_resolve.parseIpLiteral("2001:db9::1", 0);
    try std.testing.expect(!sing_box_match.matchAddr(&result.data, ip6_2));
}

test "hosts lookupall returns expected mapping" {
    const allocator = std.testing.allocator;

    const content =
        \\# 测试 hosts 文件
        \\127.0.0.1 localhost localhost.localdomain
        \\192.168.1.1 router gateway
        \\::1 ip6-localhost
        \\
    ;

    var data = try hosts.parse(allocator, content);
    defer data.deinit();

    if (try hosts.lookupAll(&data, "localhost", null, allocator)) |ips| {
        defer allocator.free(ips);
        try std.testing.expect(ips.len > 0);
        try std.testing.expectEqualStrings("127.0.0.1", ips[0]);
    } else {
        return error.TestUnexpectedResult;
    }

    if (try hosts.lookupAll(&data, "router", null, allocator)) |ips| {
        defer allocator.free(ips);
        try std.testing.expect(ips.len > 0);
        try std.testing.expectEqualStrings("192.168.1.1", ips[0]);
    } else {
        return error.TestUnexpectedResult;
    }

    try std.testing.expect((try hosts.lookupAll(&data, "notfound", null, allocator)) == null);
}

test "domain_list match supports exact and wildcard" {
    const allocator = std.testing.allocator;

    const content =
        \\# 测试域名列表
        \\example.com
        \\*.test.com
        \\/^regex\\.example\\.com$/
        \\
        \\another.com
    ;

    var result = try build_data.fromContent(allocator, content, .domain_list);
    defer result.data.deinit();

    try std.testing.expect(try sing_box_match.match(&result.data, "example.com"));
    try std.testing.expect(try sing_box_match.match(&result.data, "sub.test.com"));
    try std.testing.expect(try sing_box_match.match(&result.data, "another.com"));
    try std.testing.expect(!try sing_box_match.match(&result.data, "notfound.com"));
}

test "adguard supports important/exclude semantics" {
    const allocator = std.testing.allocator;

    const content =
        \\||ads.example^$important
        \\@@||ads.example^$important
        \\||normal.example^
        \\@@||normal.example^
    ;

    var result = try build_data.fromContent(allocator, content, .adguard);
    defer result.data.deinit();

    try std.testing.expect(result.data.entryCount() > 0);
    try std.testing.expect(!try sing_box_match.match(&result.data, "ads.example"));
    try std.testing.expect(!try sing_box_match.match(&result.data, "normal.example"));

    const content2 =
        \\||imp.example^$important
        \\@@||imp.example^
    ;
    var result2 = try build_data.fromContent(allocator, content2, .adguard);
    defer result2.data.deinit();
    try std.testing.expect(try sing_box_match.match(&result2.data, "imp.example"));
}

test "adguard rejects invalid regex" {
    const allocator = std.testing.allocator;
    try std.testing.expectError(error.InvalidFormat, build_data.fromContent(allocator, "/[/", .adguard));
}

test "adguard compile to sing_box keeps semantics" {
    const allocator = std.testing.allocator;

    const content =
        \\||a.example^
        \\@@||a.example^
        \\||b.example^$important
    ;

    var result = try build_data.fromContent(allocator, content, .adguard);
    defer result.data.deinit();

    try std.testing.expect(result.compiled_to_srs);
    try std.testing.expect(!try sing_box_match.match(&result.data, "a.example"));
    try std.testing.expect(try sing_box_match.match(&result.data, "b.example"));
}

test "resource formats release partial results on allocation failure" {
    // SafeAllocator can grow in place; force allocation paths for deterministic failure coverage.
    var backing = std.testing.FailingAllocator.init(std.testing.allocator, .{ .resize_fail_index = 0 });
    try std.testing.checkAllAllocationFailures(backing.allocator(), parseAndDeinit, .{
        "192.0.2.1 one.example two.example\n2001:db8::1 v6.example\n",
        @import("wizdns").resources.types.ResourceFormat.hosts,
    });
    try std.testing.checkAllAllocationFailures(backing.allocator(), parseAndDeinit, .{
        "192.0.2.0/24\n2001:db8::/32\n",
        @import("wizdns").resources.types.ResourceFormat.addr_list,
    });
    try std.testing.checkAllAllocationFailures(backing.allocator(), parseAndDeinit, .{
        "$ORIGIN example.com.\n$TTL 60\n@ IN SOA ns hostmaster 1 2 3 4 5\n@ IN HINFO x86 linux\n@ IN RP admin text\n_sip IN SRV 1 2 5060 sip\n@ IN NAPTR 1 1 S SIP+D2U regexp replacement\n@ IN CAA 0 issue ca.example\nwww IN CNAME @\n",
        @import("wizdns").resources.types.ResourceFormat.zone_file,
    });
    try std.testing.checkAllAllocationFailures(backing.allocator(), parseAndDeinit, .{
        "example.com\n/regex\\.example/\n",
        @import("wizdns").resources.types.ResourceFormat.domain_list,
    });
    try std.testing.checkAllAllocationFailures(backing.allocator(), parseAndDeinit, .{
        "||ads.example^\n/regex\\.example/\n@@||allow.example^\n@@/safe/\n" ++
            "||block.example^$important\n@@||pass.example^$important\n/block/$important\n@@/pass/$important\n",
        @import("wizdns").resources.types.ResourceFormat.adguard,
    });
    try std.testing.checkAllAllocationFailures(backing.allocator(), parseAndDeinit, .{
        &flat_regex_srs,
        @import("wizdns").resources.types.ResourceFormat.sing_box,
    });
    const nested_srs = [_]u8{ 0x53, 0x52, 0x53, 0x01, 0x78, 0xDA, 0x63, 0x64, 0x64, 0x64, 0x62, 0x64, 0x64, 0x64, 0x60, 0x66, 0x64, 0x4F, 0xAD, 0x48, 0xCC, 0x2D, 0xC8, 0x49, 0xFD, 0xCF, 0xC0, 0xC0, 0x20, 0xFC, 0x9F, 0x91, 0x01, 0x00, 0x2F, 0xE5, 0x05, 0x12 };
    try std.testing.checkAllAllocationFailures(backing.allocator(), parseAndDeinit, .{
        &nested_srs,
        @import("wizdns").resources.types.ResourceFormat.sing_box,
    });
    try std.testing.checkAllAllocationFailures(backing.allocator(), parseAndDeinit, .{
        &flat_addr_srs,
        @import("wizdns").resources.types.ResourceFormat.sing_box,
    });
}

test "sing_box rejects unsupported version early" {
    const allocator = std.testing.allocator;
    const content = [_]u8{ 0x53, 0x52, 0x53, 0x06 };
    try std.testing.expectError(error.UnsupportedVersion, sing_box.parse(allocator, &content));
}

test "sing_box rejects an invalid domain regex" {
    const content = [_]u8{ 0x53, 0x52, 0x53, 0x01, 0x78, 0xDA, 0x63, 0x64, 0x60, 0x61, 0x64, 0x8C, 0xFE, 0xCF, 0x00, 0x00, 0x03, 0x40, 0x01, 0x62 };
    try std.testing.expectError(error.InvalidFormat, sing_box.parse(std.testing.allocator, &content));
}

test "sing_box rejects excessive logical nesting" {
    const content = [_]u8{ 0x53, 0x52, 0x53, 0x01, 0x78, 0xDA, 0x63, 0x64, 0x64, 0x60, 0x1C, 0x45, 0x03, 0x8B, 0x18, 0xFE, 0x33, 0x0C, 0x38, 0x00, 0x00, 0xCF, 0x28, 0x02, 0x03 };
    try std.testing.expectError(error.InvalidFormat, sing_box.parse(std.testing.allocator, &content));
}

test "sing_box logical and invert semantics" {
    const allocator = std.testing.allocator;

    const logical_true = [_]u8{ 0x53, 0x52, 0x53, 0x01, 0x78, 0xDA, 0x63, 0x64, 0x64, 0x60, 0x60, 0x00, 0x00, 0x00, 0x0E, 0x00, 0x03 };
    var data_true = try sing_box.parse(allocator, &logical_true);
    defer data_true.deinit();
    try std.testing.expect(try sing_box_match.match(&data_true, "example.com"));

    const logical_false = [_]u8{ 0x53, 0x52, 0x53, 0x01, 0x78, 0xDA, 0x63, 0x64, 0x64, 0x60, 0x60, 0x04, 0x00, 0x00, 0x0F, 0x00, 0x04 };
    var data_false = try sing_box.parse(allocator, &logical_false);
    defer data_false.deinit();
    try std.testing.expect(!try sing_box_match.match(&data_false, "example.com"));
}

test "sing_box flattens simple default rule to top-level matchers" {
    const allocator = std.testing.allocator;

    // default rule: domain_keyword=["example"], invert=false
    const content = [_]u8{ 0x53, 0x52, 0x53, 0x01, 0x78, 0x9C, 0x63, 0x64, 0x60, 0x66, 0x64, 0x4F, 0xAD, 0x48, 0xCC, 0x2D, 0xC8, 0x49, 0xFD, 0xCF, 0x00, 0x00, 0x14, 0x20, 0x03, 0xF8 };
    var data = try sing_box.parse(allocator, &content);
    defer data.deinit();

    try std.testing.expectEqual(@as(usize, 0), data.sing_box.rules.len);
    try std.testing.expectEqual(@as(usize, 1), data.sing_box.keyword_entries.len);
    try std.testing.expect(try sing_box_match.match(&data, "api.example.com"));
    try std.testing.expect(!try sing_box_match.match(&data, "nomatch.test"));

    const addr = try dns_resolve.parseIpLiteral("1.1.1.1", 0);
    try std.testing.expect(!sing_box_match.matchAddr(&data, addr));
}

test "sing_box unsupported item with invert does not false-positive" {
    const allocator = std.testing.allocator;

    // default rule: network_is_expensive + invert=true
    const content = [_]u8{ 0x53, 0x52, 0x53, 0x01, 0x78, 0xDA, 0x63, 0x64, 0x10, 0xFE, 0xCF, 0x08, 0x00, 0x02, 0x42, 0x01, 0x15 };
    var data = try sing_box.parse(allocator, &content);
    defer data.deinit();

    try std.testing.expect(data.sing_box.rules.len > 0);
    try std.testing.expect(!try sing_box_match.match(&data, "example.com"));
}

test "sing_box addr match ignores domain-only inverted rule" {
    const allocator = std.testing.allocator;

    // default rule: domain_keyword=["example"], invert=true
    const content = [_]u8{ 0x53, 0x52, 0x53, 0x01, 0x78, 0xDA, 0x63, 0x64, 0x60, 0x66, 0x64, 0x4F, 0xAD, 0x48, 0xCC, 0x2D, 0xC8, 0x49, 0xFD, 0xCF, 0x08, 0x00, 0x14, 0x21, 0x03, 0xF9 };
    var data = try sing_box.parse(allocator, &content);
    defer data.deinit();

    const addr = try dns_resolve.parseIpLiteral("1.1.1.1", 0);
    try std.testing.expect(!sing_box_match.matchAddr(&data, addr));
}

test "sing_box nested logical with unsupported child does not false-positive" {
    const allocator = std.testing.allocator;

    // and(
    //   or(default(network_is_expensive, invert=true)),
    //   default(empty, invert=false)
    // )
    // An unsupported condition cannot satisfy a conjunction.
    const content = [_]u8{ 0x53, 0x52, 0x53, 0x01, 0x78, 0xDA, 0x63, 0x64, 0x64, 0x60, 0x62, 0x64, 0x64, 0x64, 0x10, 0xFE, 0xCF, 0xC8, 0xC0, 0xF0, 0x9F, 0x81, 0x01, 0x00, 0x0A, 0xFE, 0x02, 0x1A };
    var data = try sing_box.parse(allocator, &content);
    defer data.deinit();

    try std.testing.expect(!try sing_box_match.match(&data, "example.com"));

    const addr = try dns_resolve.parseIpLiteral("1.1.1.1", 0);
    try std.testing.expect(!sing_box_match.matchAddr(&data, addr));
}

test "sing_box nested logical keeps positive hit with unsupported sibling" {
    const allocator = std.testing.allocator;

    // or(
    //   or(default(domain_keyword=["example"])),
    //   default(network_is_expensive, invert=true) // unsupported sibling
    // )
    // A supported alternative can still satisfy a disjunction.
    const content = [_]u8{ 0x53, 0x52, 0x53, 0x01, 0x78, 0xDA, 0x63, 0x64, 0x64, 0x64, 0x62, 0x64, 0x64, 0x64, 0x60, 0x66, 0x64, 0x4F, 0xAD, 0x48, 0xCC, 0x2D, 0xC8, 0x49, 0xFD, 0xCF, 0xC0, 0xC0, 0x20, 0xFC, 0x9F, 0x91, 0x01, 0x00, 0x2F, 0xE5, 0x05, 0x12 };
    var data = try sing_box.parse(allocator, &content);
    defer data.deinit();

    try std.testing.expect(try sing_box_match.match(&data, "example.com"));
    try std.testing.expect(!try sing_box_match.match(&data, "nomatch.test"));
}

test "sing_box keyword ownership preserves lowercase matching across merged rules" {
    // Two default rules: keywords [ALPHA, BeTa] and [GaMmA].
    const content = [_]u8{ 0x53, 0x52, 0x53, 0x01, 0x78, 0x9c, 0x63, 0x62, 0x60, 0x66, 0x62, 0x75, 0xf4, 0x09, 0xf0, 0x70, 0x64, 0x71, 0x4a, 0x0d, 0x49, 0xfc, 0xcf, 0xc0, 0xc0, 0xcc, 0xc8, 0xea, 0x9e, 0xe8, 0x9b, 0xeb, 0xf8, 0x9f, 0x01, 0x00, 0x4b, 0x51, 0x06, 0x7d };
    var data = try sing_box.parse(std.testing.allocator, &content);
    defer data.deinit();
    try std.testing.expectEqual(@as(usize, 3), data.sing_box.keyword_entries.len);
    for (data.sing_box.keyword_entries, [_][]const u8{ "alpha", "beta", "gamma" }) |actual, expected| {
        try std.testing.expectEqualStrings(expected, actual);
    }
    for ([_][]const u8{ "ALPHA.example", "beta.example", "GaMmA.example" }) |name| {
        try std.testing.expect(try sing_box_match.match(&data, name));
    }
    try std.testing.expect(!try sing_box_match.match(&data, "absent.example"));
    try std.testing.checkAllAllocationFailures(std.testing.allocator, parseAndDeinit, .{ &content, @import("wizdns").resources.types.ResourceFormat.sing_box });
}

test "sing-box releases preserve suffix markers, UTF-8 and unknown conditions" {
    for (@import("../../support/srs_samples.zig").samples, 1..) |sample, v| {
        try std.testing.expectEqual(v, sample[3]);
        var result = try buildFromReleasedSource(std.testing.allocator, sample, .sing_box);
        defer result.data.deinit();
        for ([_][]const u8{ "a\\.b.test", "中文.test", "exact.test", "s.test", "sub.s.test", "sub.only.test", "a\\\\.s.test" }) |text|
            try std.testing.expect(try sing_box_match.match(&result.data, text));
        for ([_][]const u8{ "a.b.test", "only.test", "a\\.only.test", "a\\.s.test", "not.test" }) |text|
            try std.testing.expect(!try sing_box_match.match(&result.data, text));
    }
}

test "resources: escaped labels remain distinct across text formats" {
    const Format = @import("wizdns").resources.types.ResourceFormat;
    inline for (.{ Format.hosts, Format.zone_file, Format.domain_list }, .{
        "192.0.2.1 a\\046b.test\n", "$ORIGIN test.\na\\046b 60 IN A 192.0.2.1\n", "a\\046b.test\n",
    }) |format, source| {
        var result = try buildFromReleasedSource(std.testing.allocator, source, format);
        defer result.data.deinit();
        for ([_][]const u8{ "A\\.B.test.", "a.b.test" }, [_]bool{ true, false }) |name, want| {
            try std.testing.expectEqual(want, switch (format) {
                .hosts => hosts.hasMatch(&result.data, name, 1),
                .zone_file => try formats.zone_file.match(&result.data, name),
                .domain_list => try sing_box_match.match(&result.data, name),
                else => unreachable,
            });
        }
    }
    var ad = try buildFromReleasedSource(std.testing.allocator, "||b.test^\n|x\\046y.test^\n||*.w.test^\n", .adguard);
    try std.testing.expect(try sing_box_match.match(&ad.data, "x\\.y.test"));
    try std.testing.expect(!try sing_box_match.match(&ad.data, "x.y.test"));
    try std.testing.expect(!try sing_box_match.match(&ad.data, "x\\.w.test"));
    try std.testing.expect(try sing_box_match.match(&ad.data, "x.w.test"));
    defer ad.data.deinit();
    try std.testing.expect(!try sing_box_match.match(&ad.data, "a\\.b.test"));
    try std.testing.expect(try sing_box_match.match(&ad.data, "a\\\\.b.test"));
}

test "resources: file wildcard syntax is independent of DNS escapes" {
    const a = std.testing.allocator;
    for ([_][]const u8{ "a\\*.test", "a\\042.test" }) |line| {
        var data = try buildFromReleasedSource(a, line, .domain_list);
        defer data.data.deinit();
        try std.testing.expect(try sing_box_match.match(&data.data, "a*.test"));
        try std.testing.expect(!try sing_box_match.match(&data.data, "abc.test"));
    }
    try std.testing.expectError(error.InvalidFormat, buildFromReleasedSource(a, "a*.test", .domain_list));
    for ([_][]const u8{ "||*.a\\.b.test^", "||*.a\\046b.test^" }) |line| {
        var data = try buildFromReleasedSource(a, line, .adguard);
        defer data.data.deinit();
        try std.testing.expect(try sing_box_match.match(&data.data, "x.a\\.b.test"));
        try std.testing.expect(!try sing_box_match.match(&data.data, "x.a.b.test"));
        try std.testing.expect(!try sing_box_match.match(&data.data, "x\\.a\\.b.test"));
    }
}

test "resources: wire UTF-8 uses decimal escapes and does not imply IDNA conversion" {
    const dns = @import("wizdns").wire.dns;
    const a = std.testing.allocator;
    const query = try dns.address_query.buildQueryPacket(a, "中文.test", 1);
    defer a.free(query);
    var buf: [dns.name.MAX_PRESENTATION_BYTES]u8 = undefined;
    const parsed = try dns.parseRequestIntoBuffer(query, &buf);
    try std.testing.expectEqualStrings("\\228\\184\\173\\230\\150\\135.test", parsed.name);
    for (@import("../../support/srs_samples.zig").samples) |sample| {
        var data = try buildFromReleasedSource(a, sample, .sing_box);
        defer data.data.deinit();
        try std.testing.expect(!try sing_box_match.matchNormalized(&data.data, parsed.name));
        try std.testing.expect(!try sing_box_match.matchNormalized(&data.data, "xn--fiq228c.test"));
    }
    var text = try buildFromReleasedSource(a, parsed.name, .domain_list);
    defer text.data.deinit();
    try std.testing.expect(try sing_box_match.matchNormalized(&text.data, parsed.name));
}
