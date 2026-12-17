// Regression tests for zone-file, AdGuard, and sing-box SRS format parsers.

const std = @import("std");
const ti = @import("wizdns").internals;

const zone_file = ti.resources.format.zone_file;
const adguard = ti.resources.format.adguard;
const sing_box = ti.resources.format.sing_box;

test "resources.zone_file: parses multiline non-SOA records and quoted HINFO/CAA" {
    const allocator = std.testing.allocator;
    const content =
        \\$ORIGIN example.com.
        \\$TTL 300
        \\multi IN TXT (
        \\  "part-one"
        \\  "part-two"
        \\)
        \\host IN HINFO "x86 64" "Linux 6"
        \\sec IN CAA 0 issue "letsencrypt.org"
    ;

    var data = try zone_file.parse(allocator, content);
    defer data.deinit();

    const txt_recs = (try zone_file.lookup(&data, "multi.example.com", 16, allocator)) orelse return error.TestUnexpectedResult;
    defer allocator.free(txt_recs);
    try std.testing.expectEqual(@as(usize, 1), txt_recs.len);

    const hinfo_recs = (try zone_file.lookup(&data, "host.example.com", 13, allocator)) orelse return error.TestUnexpectedResult;
    defer allocator.free(hinfo_recs);
    try std.testing.expectEqual(@as(usize, 1), hinfo_recs.len);

    const caa_recs = (try zone_file.lookup(&data, "sec.example.com", 257, allocator)) orelse return error.TestUnexpectedResult;
    defer allocator.free(caa_recs);
    try std.testing.expectEqual(@as(usize, 1), caa_recs.len);
}

test "resources.adguard: compiles regex rules and important/exclude matchers" {
    const allocator = std.testing.allocator;
    const content =
        \\||ads.example^$important
        \\@@||ads.example^
        \\/tracker-[0-9]+\.example/
        \\||unsupported.example^$client=127.0.0.1
    ;

    var parsed = try adguard.parseToMatcher(allocator, content);
    defer parsed.deinit(allocator);

    try std.testing.expect(parsed.important_matcher != null);
    try std.testing.expect(parsed.important_matcher.?.match("ads.example"));
    try std.testing.expect(parsed.exclude_matcher != null);
    try std.testing.expect(parsed.exclude_matcher.?.match("ads.example"));
    try std.testing.expectEqual(@as(usize, 1), parsed.regex_entries.len);
    try std.testing.expectEqualStrings("tracker-[0-9]+\\.example", parsed.regex_entries[0].domain);
    try std.testing.expect(parsed.matcher == null or !parsed.matcher.?.match("unsupported.example"));
}

test "resources.sing_box: rejects truncated/corrupt zlib stream cleanly" {
    const allocator = std.testing.allocator;
    // Valid SRS v1 header ("SRS", version=1) followed by malformed zlib bytes.
    const corrupt = [_]u8{ 'S', 'R', 'S', 0x01, 0x78, 0x9c, 0xff, 0xff };
    try std.testing.expectError(error.ReadFailed, sing_box.parse(allocator, &corrupt));
}
