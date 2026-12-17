// Unsupported SRS conditions cannot become matches through logical inversion.
const std = @import("std");
const ti = @import("wizdns").internals;
const formats = ti.resources.format;

fn checkRule(allocator: std.mem.Allocator, content: []const u8, expected: bool) !void {
    var data = try formats.sing_box.parse(allocator, content);
    defer data.deinit();
    try std.testing.expectEqual(expected, try formats.sing_box_match.match(&data, "example.com"));
    const addr = try @import("wizdns").platform.compat.dns_resolve.parseIpLiteral("192.0.2.1", 0);
    try std.testing.expectEqual(expected, formats.sing_box_match.matchAddr(&data, addr));
}

test "srs inverted unknown OR" {
    try checkRule(std.testing.allocator, "\x53\x52\x53\x01\x78\x9c\x63\x64\x64\x64\x64\x10\xfe\xcf\xc8\x08\x00\x03\x73\x01\x19", false);
}

test "srs inverted unknown AND" {
    try checkRule(std.testing.allocator, "\x53\x52\x53\x01\x78\x9c\x63\x64\x64\x60\x64\x10\xfe\xcf\xc8\x08\x00\x03\x6c\x01\x18", false);
}

test "srs nested inverted unknown" {
    try checkRule(std.testing.allocator, "\x53\x52\x53\x01\x78\x9c\x63\x64\x64\x60\x62\x64\x64\x64\x10\xfe\x0f\x24\xfe\x33\x30\x00\x00\x0b\x03\x02\x1b", false);
}

test "srs unknown OR true" {
    try checkRule(std.testing.allocator, "\x53\x52\x53\x01\x78\x9c\x63\x64\x64\x64\x62\x10\xfe\xcf\xc8\xf0\x9f\x81\x01\x00\x09\xc0\x02\x18", true);
}

test "srs unknown AND false inverted" {
    try checkRule(std.testing.allocator, "\x53\x52\x53\x01\x78\x9c\x63\x64\x64\x60\x62\x10\xfe\xcf\xc8\xf0\x9f\x91\x11\x00\x09\xb9\x02\x19", true);
}

test "srs true OR unknown inverted" {
    try checkRule(std.testing.allocator, "\x53\x52\x53\x01\x78\x9c\x63\x64\x64\x64\x62\xf8\xcf\xc0\x20\xfc\x9f\x91\x11\x00\x0a\x84\x02\x19", false);
}

test "srs unknown OR false inverted" {
    try checkRule(std.testing.allocator, "\x53\x52\x53\x01\x78\x9c\x63\x64\x64\x64\x62\x10\xfe\xcf\xc8\xf0\x9f\x91\x11\x00\x09\xc3\x02\x1a", false);
}
