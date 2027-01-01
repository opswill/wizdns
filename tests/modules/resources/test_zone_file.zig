// Resources zone file tests.

const std = @import("std");
const ti = @import("wizdns").internals;

const zone_file = ti.resources.format.zone_file;
const resources = @import("wizdns").resources.types;

fn expectHasType(records: []const resources.ZoneRecord, rtype: resources.ZoneRecordType) !void {
    for (records) |r| {
        if (r.rtype == rtype) return;
    }
    return error.TestUnexpectedResult;
}

test "zone directives reject surplus arguments without publishing a partial resource" {
    const allocator = std.testing.allocator;
    for ([_][]const u8{ "$TTL 60 extra", "$ORIGIN example. extra" }) |directive| {
        const content = try allocator.print("valid.example. IN A 192.0.2.1\n{s}\n", .{directive});
        defer allocator.free(content);
        if (zone_file.parse(allocator, content)) |result| {
            var data = result;
            data.deinit();
            return error.TestUnexpectedResult;
        } else |err| {
            try std.testing.expectEqual(error.InvalidDirective, err);
        }
    }
}

fn parseZoneDirectives(allocator: std.mem.Allocator) !void {
    var data = try zone_file.parse(allocator, "$ORIGIN example. \t; origin\r\n$TTL 60 \t; ttl\r\nwww IN A 192.0.2.1\n");
    defer data.deinit();
    try std.testing.expectEqualStrings("example.", data.zone_file.origin);
    try std.testing.expectEqualStrings("www.example.", data.zone_file.records[0].name);
    try std.testing.expectEqual(@as(u32, 60), data.zone_file.records[0].ttl);
}

test "zone directives accept trailing whitespace and comments with allocation rollback" {
    try std.testing.checkAllAllocationFailures(std.testing.allocator, parseZoneDirectives, .{});
}

test "resources.zone_file: parse + normalize + last_owner" {
    const allocator = std.testing.allocator;

    const content =
        \\; unit test zone
        \\$ORIGIN example.com.
        \\$TTL 60
        \\WWW 60 IN A 1.1.1.1
        \\ 300 IN A 2.2.2.2
    ;

    var data = try zone_file.parse(allocator, content);
    defer data.deinit();

    switch (data) {
        .zone_file => |zf| {
            try std.testing.expectEqualStrings("example.com.", zf.origin);
            try std.testing.expectEqual(@as(u32, 60), zf.default_ttl);
            try std.testing.expectEqual(@as(usize, 2), zf.records.len);

            try std.testing.expectEqualStrings("www.example.com.", zf.records[0].name);
            try std.testing.expectEqual(@as(u32, 60), zf.records[0].ttl);
            try std.testing.expectEqual(resources.ZoneRecordType.A, zf.records[0].rtype);

            // The omitted owner inherits the preceding name.
            try std.testing.expectEqualStrings(zf.records[0].name, zf.records[1].name);
            try std.testing.expectEqual(@as(u32, 300), zf.records[1].ttl);
            try std.testing.expectEqual(resources.ZoneRecordType.A, zf.records[1].rtype);
        },
        else => return error.TestUnexpectedResult,
    }
}

test "resources.zone_file: lookup follows CNAME for A query" {
    const allocator = std.testing.allocator;

    const content =
        \\$ORIGIN example.com.
        \\$TTL 60
        \\@ IN A 1.2.3.4
        \\www IN CNAME @
    ;

    var data = try zone_file.parse(allocator, content);
    defer data.deinit();

    const got = (try zone_file.lookup(&data, "www.example.com", 1, allocator)) orelse return error.TestUnexpectedResult;
    defer allocator.free(got);

    try std.testing.expectEqual(@as(usize, 2), got.len);
    try expectHasType(got, .CNAME);
    try expectHasType(got, .A);
}

test "resources.zone_file: lookup follows CNAME for non-address query" {
    const allocator = std.testing.allocator;

    var data = try zone_file.parse(allocator,
        \\$ORIGIN example.com.
        \\target IN MX 10 mail
        \\alias IN CNAME target
    );
    defer data.deinit();

    const got = (try zone_file.lookup(&data, "alias.example.com", 15, allocator)) orelse return error.TestUnexpectedResult;
    defer allocator.free(got);

    try std.testing.expectEqual(@as(usize, 2), got.len);
    try expectHasType(got, .CNAME);
    try expectHasType(got, .MX);
}

test "resources.zone_file: match() works with normalized query" {
    const allocator = std.testing.allocator;

    const content =
        \\$ORIGIN example.com.
        \\$TTL 60
        \\www IN A 1.2.3.4
    ;

    var data = try zone_file.parse(allocator, content);
    defer data.deinit();

    try std.testing.expect(try zone_file.match(&data, "www.example.com"));
    try std.testing.expect(try zone_file.match(&data, "WWW.example.com"));
    try std.testing.expect(!(try zone_file.match(&data, "nope.example.com")));
}

test "resources.zone_file: multiline SOA with parens" {
    const allocator = std.testing.allocator;

    const content =
        \\$ORIGIN example.com.
        \\$TTL 60
        \\@ 3600 IN SOA ns1.example.com. hostmaster.example.com. (
        \\  2024010101
        \\  7200
        \\  3600
        \\  1209600
        \\  60
        \\)
    ;

    var data = try zone_file.parse(allocator, content);
    defer data.deinit();

    switch (data) {
        .zone_file => |zf| {
            try std.testing.expectEqual(@as(usize, 1), zf.records.len);
            const r = zf.records[0];
            try std.testing.expectEqual(resources.ZoneRecordType.SOA, r.rtype);
            try std.testing.expectEqual(@as(u32, 3600), r.ttl);

            if (r.rdata != .SOA) return error.TestUnexpectedResult;
            try std.testing.expectEqualStrings("ns1.example.com.", r.rdata.SOA.mname);
            try std.testing.expectEqualStrings("hostmaster.example.com.", r.rdata.SOA.rname);
            try std.testing.expectEqual(@as(u32, 2024010101), r.rdata.SOA.serial);
            try std.testing.expectEqual(@as(u32, 7200), r.rdata.SOA.refresh);
            try std.testing.expectEqual(@as(u32, 3600), r.rdata.SOA.retry);
            try std.testing.expectEqual(@as(u32, 1209600), r.rdata.SOA.expire);
            try std.testing.expectEqual(@as(u32, 60), r.rdata.SOA.minimum);
        },
        else => return error.TestUnexpectedResult,
    }
}

test "resources.zone_file: invalid $TTL returns error" {
    const allocator = std.testing.allocator;

    const content =
        \\$ORIGIN example.com.
        \\$TTL not-a-number
        \\www IN A 1.2.3.4
    ;

    try std.testing.expectError(error.InvalidDirective, zone_file.parse(allocator, content));
}

test "resources.zone_file: parse error after records releases accumulated records" {
    const allocator = std.testing.allocator;

    const content =
        \\$ORIGIN example.com.
        \\www IN TXT "hello"
        \\$TTL not-a-number
    ;

    try std.testing.expectError(error.InvalidDirective, zone_file.parse(allocator, content));
}

test "resources.zone_file: invalid recognized record fails parsing" {
    const allocator = std.testing.allocator;

    const content =
        \\$ORIGIN example.com.
        \\$TTL 60
        \\www IN A ::1
    ;

    try std.testing.expectError(error.InvalidRdata, zone_file.parse(allocator, content));
    try std.testing.expectError(error.InvalidRdata, zone_file.parse(allocator, "www IN AAAA 192.0.2.1"));
}

test "resources.zone_file: omitted owner keeps its absolute name across origin changes" {
    const allocator = std.testing.allocator;
    var data = try zone_file.parse(allocator,
        \\$ORIGIN first.example.
        \\www IN A 192.0.2.1
        \\$ORIGIN second.example.
        \\    IN AAAA 2001:db8::1
    );
    defer data.deinit();
    const records = (try zone_file.lookup(&data, "www.first.example", 28, allocator)) orelse return error.TestUnexpectedResult;
    defer allocator.free(records);
    try std.testing.expectEqual(1, records.len);
    try std.testing.expectEqualStrings("www.first.example.", records[0].name);
}

test "resources.zone_file: unsupported type and trailing RDATA fail parsing" {
    const allocator = std.testing.allocator;

    try std.testing.expectError(error.UnsupportedRecordType, zone_file.parse(allocator,
        \\$ORIGIN example.com.
        \\www IN SPF "v=spf1 -all"
    ));
    try std.testing.expectError(error.InvalidRdata, zone_file.parse(allocator,
        \\$ORIGIN example.com.
        \\www IN A 1.2.3.4 trailing
    ));
}

test "resources.zone_file: owner omission follows leading whitespace" {
    const allocator = std.testing.allocator;

    const content =
        \\$ORIGIN example.com.
        \\$ttl 60
        \\A in A 1.1.1.1
        \\IN IN A 2.2.2.2
        \\300 IN A 3.3.3.3
        \\ 120 IN A 4.4.4.4
    ;

    var data = try zone_file.parse(allocator, content);
    defer data.deinit();

    switch (data) {
        .zone_file => |zf| {
            try std.testing.expectEqual(@as(usize, 4), zf.records.len);
            try std.testing.expectEqualStrings("300.example.com.", zf.records[0].name);
            try std.testing.expectEqualStrings("300.example.com.", zf.records[1].name);
            try std.testing.expectEqualStrings("a.example.com.", zf.records[2].name);
            try std.testing.expectEqualStrings("in.example.com.", zf.records[3].name);
            try std.testing.expect(zf.records[0].ttl == 120 or zf.records[1].ttl == 120);
        },
        else => return error.TestUnexpectedResult,
    }
}

test "resources.zone_file: unterminated multiline record fails parsing" {
    const allocator = std.testing.allocator;
    const content =
        \\$ORIGIN example.com.
        \\@ IN SOA ns.example.com. hostmaster.example.com. (
        \\ 1 2 3 4 5
    ;

    try std.testing.expectError(error.UnterminatedRecord, zone_file.parse(allocator, content));
}

test "resources.zone_file: parentheses inside quoted TXT stay on one line" {
    const allocator = std.testing.allocator;
    const content =
        \\$ORIGIN example.com.
        \\text IN TXT "value (without grouping"
    ;

    var data = try zone_file.parse(allocator, content);
    defer data.deinit();
    switch (data) {
        .zone_file => |zf| {
            try std.testing.expectEqual(@as(usize, 1), zf.records.len);
            try std.testing.expectEqualStrings("value (without grouping", zf.records[0].rdata.TXT);
        },
        else => return error.TestUnexpectedResult,
    }
}

test "resources.zone_file: TXT character strings concatenate without invented spaces" {
    const allocator = std.testing.allocator;
    const content =
        \\$ORIGIN example.com.
        \\joined IN TXT "hello" "world"
        \\spaced IN TXT "hello world"
        \\empty IN TXT ""
    ;

    var data = try zone_file.parse(allocator, content);
    defer data.deinit();
    const zf = data.zone_file;
    try std.testing.expectEqual(@as(usize, 3), zf.records.len);
    for ([_][]const u8{ "joined.example.com", "spaced.example.com", "empty.example.com" }, [_][]const u8{ "helloworld", "hello world", "" }) |name, expected| {
        const records = (try zone_file.lookup(&data, name, 16, allocator)) orelse return error.TestUnexpectedResult;
        defer allocator.free(records);
        try std.testing.expectEqual(@as(usize, 1), records.len);
        try std.testing.expectEqualStrings(expected, records[0].rdata.TXT);
    }
}

test "resources.zone_file: unterminated TXT quote fails the snapshot" {
    try std.testing.expectError(error.InvalidRdata, zone_file.parse(
        std.testing.allocator,
        "broken.example. IN TXT \"unterminated\n",
    ));
}

test "resources.zone_file: lookup ANY returns all matching types" {
    const allocator = std.testing.allocator;

    const content =
        \\$ORIGIN example.com.
        \\$TTL 60
        \\www IN A 1.2.3.4
        \\www IN TXT \"hello\"
    ;

    var data = try zone_file.parse(allocator, content);
    defer data.deinit();

    const got = (try zone_file.lookup(&data, "www.example.com", 255, allocator)) orelse return error.TestUnexpectedResult;
    defer allocator.free(got);

    try std.testing.expectEqual(@as(usize, 2), got.len);
    try expectHasType(got, .A);
    try expectHasType(got, .TXT);
}

test "resources.zone_file: query already contains origin" {
    const allocator = std.testing.allocator;

    const content =
        \\$ORIGIN test.net.
        \\$TTL 60
        \\www IN A 1.2.3.4
    ;

    var data = try zone_file.parse(allocator, content);
    defer data.deinit();

    try std.testing.expect(try zone_file.match(&data, "www.test.net"));
    try std.testing.expect(try zone_file.match(&data, "www.test.net."));
}

test "resources.zone_file: undotted owner and CNAME stay relative" {
    const allocator = std.testing.allocator;

    var data = try zone_file.parse(allocator,
        \\$ORIGIN example.com.
        \\notexample.com IN A 1.2.3.4
        \\alias IN CNAME notexample.com
    );
    defer data.deinit();

    try std.testing.expect(try zone_file.match(&data, "notexample.com.example.com"));
    try std.testing.expect(!(try zone_file.match(&data, "notexample.com")));

    const records = (try zone_file.lookup(&data, "alias.example.com", 1, allocator)) orelse return error.TestUnexpectedResult;
    defer allocator.free(records);
    try std.testing.expectEqual(@as(usize, 2), records.len);
    try std.testing.expectEqualStrings("notexample.com.example.com.", records[0].rdata.CNAME);
}

test "resources.zone_file: relative origin directives are canonicalized" {
    const allocator = std.testing.allocator;

    var data = try zone_file.parse(allocator,
        \\$ORIGIN example.com
        \\$ORIGIN child
        \\www IN A 1.2.3.4
    );
    defer data.deinit();

    try std.testing.expectEqualStrings("child.example.com.", data.zone_file.origin);
    try std.testing.expect(try zone_file.match(&data, "www.child.example.com"));
}

test "resources.zone_file: CNAME loop stops (no infinite loop)" {
    const allocator = std.testing.allocator;

    const content =
        \\$ORIGIN example.com.
        \\$TTL 60
        \\a IN CNAME b
        \\b IN CNAME a
    ;

    var data = try zone_file.parse(allocator, content);
    defer data.deinit();

    const got = (try zone_file.lookup(&data, "a.example.com", 1, allocator)) orelse return error.TestUnexpectedResult;
    defer allocator.free(got);

    try std.testing.expectEqual(@as(usize, 2), got.len);
    try expectHasType(got, .CNAME);
}

fn parseTxtWithWhitespace(allocator: std.mem.Allocator) !void {
    var data = try zone_file.parse(allocator, "text.example. IN TXT \"a  b\tc\" \"d\\\"e\\032f\\\\g\\000\"\n");
    defer data.deinit();
    try std.testing.expectEqualStrings("a  b\tcd\"e f\\g\x00", data.zone_file.records[0].rdata.TXT);
}

test "zone TXT preserves quoted whitespace and escaped bytes" {
    try std.testing.checkAllAllocationFailures(std.testing.allocator, parseTxtWithWhitespace, .{});
}

test "zone TXT rejects incomplete and overflowing decimal escapes" {
    for ([_][]const u8{ "\"bad\\1\"", "\"bad\\12\"", "\"bad\\256\"", "bad\\" }) |text| {
        const content = try std.testing.allocator.print("text.example. IN TXT {s}\n", .{text});
        defer std.testing.allocator.free(content);
        try std.testing.expectError(error.InvalidRdata, zone_file.parse(std.testing.allocator, content));
    }
}

test "zone TXT preserves escaped whitespace at line and comment boundaries" {
    const cases = [_]struct { text: []const u8, expected: []const u8 }{
        .{ .text = "plain\\ \n", .expected = "plain " },
        .{ .text = "plain\\\t\n", .expected = "plain\t" },
        .{ .text = "plain\\ ; comment\n", .expected = "plain " },
        .{ .text = "plain\\\t; comment\n", .expected = "plain\t" },
        .{ .text = "plain\\ \r\n", .expected = "plain " },
        .{ .text = "plain \t\r\n", .expected = "plain" },
        .{ .text = "plain\\;\\ \n", .expected = "plain; " },
        .{ .text = "(plain\\ ; comment\n \"next\")\n", .expected = "plain next" },
    };
    for (cases) |case| {
        const content = try std.testing.allocator.print("text.example. IN TXT {s}", .{case.text});
        defer std.testing.allocator.free(content);
        var data = try zone_file.parse(std.testing.allocator, content);
        defer data.deinit();
        try std.testing.expectEqualStrings(case.expected, data.zone_file.records[0].rdata.TXT);
    }
}

test "zone: a dangling escape cannot absorb the origin separator" {
    const a = std.testing.allocator;
    try std.testing.expectError(error.InvalidDomainName, zone_file.parse(a, "$ORIGIN test.\nx 60 IN CNAME end\\\n"));
    var zone = try zone_file.parse(a, "$ORIGIN test.\nx 60 IN CNAME end\\\\\nend\\\\ 60 IN A 192.0.2.1\nend\\. 60 IN A 192.0.2.2\n");
    defer zone.deinit();
    const records = (try zone_file.lookup(&zone, "X.TEST.", 1, a)).?;
    defer a.free(records);
    try std.testing.expectEqual(2, records.len);
    try std.testing.expectEqualStrings("end\\\\.test.", records[0].rdata.CNAME);
    try std.testing.expectEqualStrings(records[0].rdata.CNAME, records[1].name);
    try std.testing.expect(try zone_file.match(&zone, "end\\..test."));
}

test "zone defaults and individual records reject high-bit TTLs" {
    try std.testing.expectError(error.InvalidDirective, zone_file.parse(std.testing.allocator, "$TTL 2147483648\n"));
    try std.testing.expectError(error.InvalidRecord, zone_file.parse(std.testing.allocator, "example. 2147483648 IN A 192.0.2.1\n"));
}
