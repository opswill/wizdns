// Compiles resource patterns and transfers ownership to the destination list.
const std = @import("std");
const types = @import("../types.zig");
const logger = @import("../../observability/logger.zig");

pub fn append(
    scope: []const u8,
    comptime label: []const u8,
    allocator: std.mem.Allocator,
    regex_list: *std.ArrayList(types.DomainEntry),
    pattern: []const u8,
) !void {
    const pcre2 = @import("../../platform/mod.zig").bindings.regex;
    const pattern_copy = try allocator.dupe(u8, pattern);
    errdefer allocator.free(pattern_copy);

    var diagnostic: pcre2.CompileDiagnostic = .{};
    const regex_code = pcre2.compileDomainCode(pattern_copy, &diagnostic) catch |err| {
        if (err == error.OutOfMemory) return err;
        logger.err(scope, label ++ " compile failed (code {d}, offset {d}): {s}", .{ diagnostic.code, diagnostic.offset, pattern });
        return error.InvalidFormat;
    };
    errdefer pcre2.pcre2_code_free_8(regex_code);

    try regex_list.append(allocator, .{
        .domain = pattern_copy,
        .is_regex = true,
        .regex_code = regex_code,
    });
}

pub fn deinitList(allocator: std.mem.Allocator, list: *std.ArrayList(types.DomainEntry)) void {
    for (list.items) |entry| entry.deinit(allocator);
    list.deinit(allocator);
}
