// Empty SRS IP sets remain predicates rather than unconditional rules.
const std = @import("std");
const ti = @import("wizdns").internals;
const formats = ti.resources.format;

fn checkEmptySet(allocator: std.mem.Allocator, content: []const u8, expected: bool) !void {
    var data = try formats.sing_box.parse(allocator, content);
    defer data.deinit();
    try std.testing.expectEqual(expected, try formats.sing_box_match.match(&data, "example.com"));
    const addr = try @import("wizdns").platform.compat.dns_resolve.parseIpLiteral("192.0.2.1", 0);
    try std.testing.expectEqual(expected, formats.sing_box_match.matchAddr(&data, addr));
}

test "srs empty IP set positive preserves matching semantics" {
    const content = "\x53\x52\x53\x01\x78\x9c\x63\x64\x60\x63\x64\x80\x82\xff\x0c\x00\x02\x6d\x01\x08";
    try std.testing.checkAllAllocationFailures(std.testing.allocator, checkEmptySet, .{ content, false });
}

test "srs empty IP set inverted preserves matching semantics" {
    const content = "\x53\x52\x53\x01\x78\x9c\x63\x64\x60\x63\x64\x80\x82\xff\x8c\x00\x02\x6e\x01\x09";
    try std.testing.checkAllAllocationFailures(std.testing.allocator, checkEmptySet, .{ content, true });
}

test "srs empty IP set with domain condition preserves matching semantics" {
    try checkEmptySet(std.testing.allocator, "\x53\x52\x53\x01\x78\x9c\x63\x64\x60\x66\x64\x4f\xad\x48\xcc\x2d\xc8\x49\x65\x63\x64\x80\x82\xff\x0c\x00\x32\x2d\x03\xff", false);
}

test "srs absent predicates preserves matching semantics" {
    try checkEmptySet(std.testing.allocator, "\x53\x52\x53\x01\x78\x9c\x63\x64\xf8\xcf\x00\x00\x02\x06\x01\x01", true);
}
