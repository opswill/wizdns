// Config loader diagnostics tests.

const std = @import("std");
const wizdns = @import("wizdns");

const config = wizdns.config;

test "config.loader diagnostics: invalid JSON line/column must be stable" {
    const allocator = std.testing.allocator;

    const bad = @embedFile("../../fixtures/config/invalid_missing_comma.json");

    var diagnostics = std.json.Scanner.Diagnostics{};
    var scanner = std.json.Scanner.initCompleteInput(allocator, bad);
    defer scanner.deinit();
    scanner.enableDiagnostics(&diagnostics);

    _ = std.json.parseFromTokenSource(std.json.Value, allocator, &scanner, .{}) catch |err| {
        try std.testing.expectEqual(error.SyntaxError, err);

        // The missing comma is reported with one-based line and column numbers.
        try std.testing.expectEqual(@as(u32, 3), diagnostics.getLine());
        try std.testing.expectEqual(@as(u32, 3), diagnostics.getColumn());
        return;
    };

    try std.testing.expect(false);
}

test "config.loader: invalid JSON still returns SyntaxError" {
    const allocator = std.testing.allocator;

    const bad = @embedFile("../../fixtures/config/invalid_missing_comma.json");

    const tmpdir = @import("../../support/core/tmpdir.zig");
    var t = tmpdir.Tmp.init();
    defer t.deinit();

    try tmpdir.writeFile(t.dir(), "config.json", bad);

    const path = try t.pathAlloc(allocator, "config.json");
    defer allocator.free(path);

    try std.testing.expectError(error.SyntaxError, config.loader.load(std.testing.io, allocator, path));
}

test "config.loader: preserve rule list errors and validate match before actions" {
    const tmpdir = @import("../../support/core/tmpdir.zig");
    var t = tmpdir.Tmp.init();
    defer t.deinit();
    const path = try t.pathAlloc(std.testing.allocator, "config.json");
    defer std.testing.allocator.free(path);

    const cases = [_]struct { field: []const u8, expected: anyerror }{
        .{ .field = "\"request\":false", .expected = error.InvalidRequestType },
        .{ .field = "\"response\":false", .expected = error.InvalidResponseType },
        .{ .field = "\"request\":[false]", .expected = error.InvalidRequestType },
        .{ .field = "\"response\":[false]", .expected = error.InvalidResponseEntryType },
        .{ .field = "\"request\":[{}]", .expected = error.MissingMatch },
        .{ .field = "\"response\":[{\"match\":{\"rcode\":[\"NOERROR\"]}}]", .expected = error.MissingActions },
    };
    for (cases) |case| {
        var buf: [128]u8 = undefined;
        const json = try std.mem.print(&buf, "{{\"rules\":[{{\"name\":\"r\",{s}}}]}}", .{case.field});
        try tmpdir.writeFile(t.dir(), "config.json", json);
        try std.testing.expectError(case.expected, config.loader.load(std.testing.io, std.testing.allocator, path));
    }
}

test "config.loader: remote options preserve field errors and integer limits" {
    const tmpdir = @import("../../support/core/tmpdir.zig");
    var t = tmpdir.Tmp.init();
    defer t.deinit();
    const path = try t.pathAlloc(std.testing.allocator, "config.json");
    defer std.testing.allocator.free(path);
    const cases = [_]struct { field: []const u8, expected: anyerror }{
        .{ .field = "\"cache_path\":false", .expected = error.InvalidResourceSource },
        .{ .field = "\"timeout\":1", .expected = error.InvalidResourceSource },
        .{ .field = "\"retry\":-1", .expected = error.InvalidResourceSource },
        .{ .field = "\"retry\":4294967296", .expected = error.InvalidResourceSource },
        .{ .field = "\"update_interval\":1", .expected = error.InvalidUpdateInterval },
        .{ .field = "\"proxy\":{\"unknown\":true}", .expected = error.UnknownConfigField },
    };
    for (cases) |case| {
        var buf: [256]u8 = undefined;
        const json = try std.mem.print(&buf,
            \\{{"resources":[{{"name":"list","type":"remote","format":"hosts","source":{{"url":"https://example.com",{s}}}}}]}}
        , .{case.field});
        try tmpdir.writeFile(t.dir(), "config.json", json);
        try std.testing.expectError(case.expected, config.loader.load(std.testing.io, std.testing.allocator, path));
    }
}

test "config.loader: global and global.metrics reject unknown fields with UnknownConfigField" {
    const tmpdir = @import("../../support/core/tmpdir.zig");
    var t = tmpdir.Tmp.init();
    defer t.deinit();
    const path = try t.pathAlloc(std.testing.allocator, "config.json");
    defer std.testing.allocator.free(path);
    const cases = [_]struct { json: []const u8, expected: anyerror }{
        .{ .json = "{\"global\":123}", .expected = error.InvalidGlobalType },
        .{ .json = "{\"global\":{\"unknown\":true}}", .expected = error.UnknownConfigField },
        .{ .json = "{\"global\":{\"metrics\":{\"enabled\":true}}}", .expected = error.UnknownConfigField },
        .{ .json = "{\"global\":{\"cache\":{\"unknown\":1}}}", .expected = error.UnknownConfigField },
        .{ .json = "{\"global\":{\"log\":{\"level\":\"info\",\"rotate\":{\"unknown\":1}}}}", .expected = error.UnknownConfigField },
    };
    for (cases) |case| {
        try tmpdir.writeFile(t.dir(), "config.json", case.json);
        try std.testing.expectError(case.expected, config.loader.load(std.testing.io, std.testing.allocator, path));
    }
}
