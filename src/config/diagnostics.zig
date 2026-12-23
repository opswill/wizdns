// Path formatting and pre-logger console diagnostics for config loading and validation.

const std = @import("std");
const platform = @import("../platform/mod.zig");

pub const MAX_PATH_BUF = 320;

pub fn formatPath(
    buf: []u8,
    base: []const u8,
    comptime suffix_fmt: []const u8,
    suffix_args: anytype,
) []const u8 {
    if (base.len == 0) {
        return std.mem.print(buf, suffix_fmt, suffix_args) catch "";
    }
    return std.mem.print(buf, "{s}." ++ suffix_fmt, .{base} ++ suffix_args) catch base;
}

pub fn formatIndexPath(
    buf: []u8,
    base: []const u8,
    comptime suffix_fmt: []const u8,
    suffix_args: anytype,
) []const u8 {
    if (base.len == 0) {
        return std.mem.print(buf, suffix_fmt, suffix_args) catch "";
    }
    return std.mem.print(buf, "{s}" ++ suffix_fmt, .{base} ++ suffix_args) catch base;
}

/// Configuration errors occur before logger startup.
pub fn reportLoadError(
    comptime scope: []const u8,
    path: []const u8,
    comptime fmt: []const u8,
    args: anytype,
) void {
    if (path.len == 0) {
        platform.compat.console.print("[{s}] ERROR: " ++ fmt ++ "\n", .{scope} ++ args);
    } else {
        platform.compat.console.print("[{s}] ERROR ({s}): " ++ fmt ++ "\n", .{ scope, path } ++ args);
    }
}

fn keyIn(comptime keys: anytype, key: []const u8) bool {
    inline for (keys) |known| {
        if (std.mem.eql(u8, key, known)) return true;
    }
    return false;
}

pub fn requireOnlyKnownFields(
    comptime scope: []const u8,
    obj: std.json.ObjectMap,
    path: []const u8,
    comptime keys: anytype,
    comptime label: []const u8,
) !void {
    var it = obj.iterator();
    while (it.next()) |entry| {
        const key = entry.key_ptr.*;
        if (!keyIn(keys, key)) {
            reportLoadError(scope, path, "{s} 不支持字段 \"{s}\"", .{ label, key });
            return error.UnknownConfigField;
        }
    }
}

pub fn requireExactlyOneKnownField(
    comptime scope: []const u8,
    obj: std.json.ObjectMap,
    path: []const u8,
    comptime keys: anytype,
    comptime label: []const u8,
    no_field_error: anyerror,
    multiple_error: anyerror,
) ![]const u8 {
    var found: ?[]const u8 = null;
    var it = obj.iterator();
    while (it.next()) |entry| {
        const key = entry.key_ptr.*;
        if (!keyIn(keys, key)) {
            reportLoadError(scope, path, "{s} 不支持字段 \"{s}\"", .{ label, key });
            return error.UnknownConfigField;
        }
        if (found != null) {
            reportLoadError(scope, path, "{s} 只能包含一个语义字段，不能同时包含 \"{s}\" 和 \"{s}\"", .{ label, found.?, key });
            return multiple_error;
        }
        found = key;
    }

    return found orelse {
        reportLoadError(scope, path, "{s} 缺少语义字段", .{label});
        return no_field_error;
    };
}

pub fn parseStringArray(
    comptime scope: []const u8,
    val: std.json.Value,
    allocator: std.mem.Allocator,
    path: []const u8,
) ![]const []const u8 {
    if (val != .array) {
        reportLoadError(scope, path, "必须是数组", .{});
        return error.ExpectedArray;
    }
    const array_val = val.array;
    if (array_val.items.len == 0) {
        reportLoadError(scope, path, "不能为空数组", .{});
        return error.EmptyStringArray;
    }
    var result = try allocator.alloc([]const u8, array_val.items.len);
    errdefer allocator.free(result);
    for (array_val.items, 0..) |item, i| {
        if (item != .string) {
            var pbuf: [MAX_PATH_BUF]u8 = undefined;
            const item_path = formatIndexPath(&pbuf, path, "[{d}]", .{i});
            reportLoadError(scope, item_path, "必须是字符串", .{});
            return error.ExpectedString;
        }
        result[i] = item.string;
    }
    return result;
}

pub fn reportLoadInfo(
    comptime scope: []const u8,
    comptime fmt: []const u8,
    args: anytype,
) void {
    platform.compat.console.print("[{s}] INFO: " ++ fmt ++ "\n", .{scope} ++ args);
}

pub fn requireKnownFields(
    comptime T: type,
    comptime scope: []const u8,
    obj: std.json.ObjectMap,
    path: []const u8,
) !void {
    const field_names = @typeInfo(T).@"struct".field_names;
    var it = obj.iterator();
    while (it.next()) |entry| {
        const key = entry.key_ptr.*;
        // Allow only the standard root-level JSON Schema "$schema" field.
        if (path.len == 0 and std.mem.eql(u8, key, "$schema")) continue;
        var found = false;
        inline for (field_names) |field_name| {
            if (std.mem.eql(u8, key, field_name)) {
                found = true;
                break;
            }
        }
        if (!found) {
            reportLoadError(scope, path, "未知配置字段 \"{s}\"", .{key});
            return error.UnknownConfigField;
        }
    }

    inline for (field_names, @typeInfo(T).@"struct".field_types) |field_name, field_type| {
        const NestedStruct = comptime extractNestedStruct(field_type);
        if (NestedStruct != void) {
            if (obj.get(field_name)) |val| {
                if (val == .object) {
                    var pbuf: [MAX_PATH_BUF]u8 = undefined;
                    const nested_path = formatPath(&pbuf, path, "{s}", .{field_name});
                    try requireKnownFields(NestedStruct, scope, val.object, nested_path);
                }
            }
        }
    }
}

fn extractNestedStruct(comptime T: type) type {
    return switch (@typeInfo(T)) {
        .@"struct" => T,
        .optional => |opt| switch (@typeInfo(opt.child)) {
            .@"struct" => opt.child,
            else => void,
        },
        else => void,
    };
}
