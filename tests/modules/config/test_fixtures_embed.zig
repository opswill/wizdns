// Config fixtures embed tests.

const std = @import("std");
const config = @import("wizdns").config;
const tmpdir = @import("../../support/core/tmpdir.zig");

test "config.loader: minimal JSON fixture preserves settings before runtime validation" {
    const allocator = std.testing.allocator;
    var tmp = tmpdir.Tmp.init();
    defer tmp.deinit();
    const bytes = @embedFile("../../fixtures/config/valid_minimal.json");
    try tmpdir.writeFile(tmp.dir(), "config.json", bytes);
    const path = try tmp.pathAlloc(allocator, "config.json");
    defer allocator.free(path);
    var parsed = try config.loader.load(std.testing.io, allocator, path);
    defer parsed.deinit();
    try std.testing.expectEqualStrings("info", parsed.value.global.?.log.?.level);
    try std.testing.expectEqual(@as(usize, 0), parsed.value.listeners.len);
    try std.testing.expectEqual(@as(usize, 0), parsed.value.upstreams.len);
    try std.testing.expectError(error.EmptyListeners, config.validator.validate(&parsed.value, allocator));
}
