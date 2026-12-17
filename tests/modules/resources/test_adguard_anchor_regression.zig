// Verifies AdGuard domain anchors and case normalization through resource compilation.
const std = @import("std");
const formats = @import("wizdns").internals.resources.format;

test "AdGuard ending anchors exclude extended domain suffixes" {
    for ([_][]const u8{
        "|example.com|",
        "|example.com|$important",
        "||example.com|",
    }) |rule| {
        var result = try formats.build_data.fromContent(std.testing.allocator, rule, .adguard);
        defer result.data.deinit();
        try std.testing.expect(try formats.sing_box_match.match(&result.data, "example.com"));
        try std.testing.expect(!try formats.sing_box_match.match(&result.data, "example.com.evil"));
        try std.testing.expect(!try formats.sing_box_match.match(&result.data, "example.comevil"));
    }
}

test "AdGuard exception ending anchors do not exempt extended suffixes" {
    for ([_][]const u8{
        "||example.com\n@@|example.com|",
        "||example.com$important\n@@|example.com|$important",
    }) |rules| {
        var result = try formats.build_data.fromContent(std.testing.allocator, rules, .adguard);
        defer result.data.deinit();
        try std.testing.expect(!try formats.sing_box_match.match(&result.data, "example.com"));
        try std.testing.expect(try formats.sing_box_match.match(&result.data, "example.com.evil"));
    }
}

test "AdGuard non regex rules normalize domain case" {
    for ([_][]const u8{
        "EXAMPLE.COM",
        "||EXAMPLE.COM^",
        "|EXAMPLE.COM|$important",
        "0.0.0.0 EXAMPLE.COM",
    }) |rule| {
        var result = try formats.build_data.fromContent(std.testing.allocator, rule, .adguard);
        defer result.data.deinit();
        try std.testing.expect(try formats.sing_box_match.match(&result.data, "example.com"));
        try std.testing.expect(try formats.sing_box_match.match(&result.data, "EXAMPLE.COM"));
    }
}
