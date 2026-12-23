// Resource config parsing helpers for config loader.

const std = @import("std");
const types = @import("types.zig");
const common = @import("diagnostics.zig");

const SCOPE = "config.loader";

/// Parses a single resource definition and duplicates owned strings into `allocator`.
pub fn parseResource(
    val: std.json.Value,
    allocator: std.mem.Allocator,
    path: []const u8,
) !types.ResourceConfig {
    const obj = switch (val) {
        .object => |o| o,
        else => {
            common.reportLoadError(SCOPE, path, "必须是对象", .{});
            return error.InvalidResourceObject;
        },
    };

    try common.requireKnownFields(types.ResourceConfig, SCOPE, obj, path);

    const name_raw = switch (obj.get("name") orelse {
        common.reportLoadError(SCOPE, path, "缺少 name 字段", .{});
        return error.MissingResourceName;
    }) {
        .string => |s| s,
        else => {
            common.reportLoadError(SCOPE, path, "name 必须是字符串", .{});
            return error.InvalidResourceName;
        },
    };

    const type_str = switch (obj.get("type") orelse {
        common.reportLoadError(SCOPE, path, "缺少 type 字段", .{});
        return error.MissingResourceType;
    }) {
        .string => |s| s,
        else => {
            common.reportLoadError(SCOPE, path, "type 必须是字符串", .{});
            return error.InvalidResourceType;
        },
    };

    const resource_type = std.meta.stringToEnum(types.ResourceType, type_str) orelse {
        common.reportLoadError(SCOPE, path, "未知的 type: {s}（支持 inline/local/remote）", .{type_str});
        return error.UnknownResourceType;
    };

    const format_str = switch (obj.get("format") orelse {
        common.reportLoadError(SCOPE, path, "缺少 format 字段", .{});
        return error.MissingResourceFormat;
    }) {
        .string => |s| s,
        else => {
            common.reportLoadError(SCOPE, path, "format 必须是字符串", .{});
            return error.InvalidResourceFormat;
        },
    };

    const resource_format = std.meta.stringToEnum(types.ResourceFormat, format_str) orelse {
        common.reportLoadError(SCOPE, path, "未知的 format: {s}（支持 hosts/domain_list/addr_list/sing_box/adguard/zone_file）", .{format_str});
        return error.UnknownResourceFormat;
    };

    const source_val = obj.get("source") orelse {
        common.reportLoadError(SCOPE, path, "缺少 source 字段", .{});
        return error.MissingResourceSource;
    };

    const source_obj = switch (source_val) {
        .object => |o| o,
        else => {
            common.reportLoadError(SCOPE, path, "source 必须是对象", .{});
            return error.InvalidResourceSource;
        },
    };

    var source_pbuf: [common.MAX_PATH_BUF]u8 = undefined;
    const source_path = common.formatPath(&source_pbuf, path, "source", .{});
    const resource_source = switch (resource_type) {
        .@"inline" => try parseInlineSource(source_obj, allocator, source_path),
        .local => try parseLocalSource(source_obj, allocator, source_path),
        .remote => try parseRemoteSource(source_obj, allocator, source_path),
    };

    return .{
        .name = try allocator.dupe(u8, name_raw),
        .type = resource_type,
        .format = resource_format,
        .source = resource_source,
    };
}

fn parseInlineSource(source_obj: std.json.ObjectMap, allocator: std.mem.Allocator, path: []const u8) !types.ResourceSource {
    try common.requireKnownFields(types.InlineSource, SCOPE, source_obj, path);
    const data_val = source_obj.get("data") orelse {
        common.reportLoadError(SCOPE, path, "inline source 缺少 data 字段", .{});
        return error.MissingInlineData;
    };
    const data_arr = switch (data_val) {
        .array => |arr| arr,
        else => {
            common.reportLoadError(SCOPE, path, "inline source data 必须是数组", .{});
            return error.InvalidInlineData;
        },
    };
    const strings = try allocator.alloc([]const u8, data_arr.items.len);
    errdefer allocator.free(strings);
    for (data_arr.items, 0..) |item, i| {
        strings[i] = switch (item) {
            .string => |s| try allocator.dupe(u8, s),
            else => {
                common.reportLoadError(SCOPE, path, "inline data 元素必须是字符串", .{});
                return error.InvalidInlineDataItem;
            },
        };
    }
    return .{ .@"inline" = .{ .data = strings } };
}

fn parseLocalSource(source_obj: std.json.ObjectMap, allocator: std.mem.Allocator, path: []const u8) !types.ResourceSource {
    try common.requireKnownFields(types.LocalSource, SCOPE, source_obj, path);
    const path_raw = switch (source_obj.get("path") orelse {
        common.reportLoadError(SCOPE, path, "local source 缺少 path 字段", .{});
        return error.MissingLocalPath;
    }) {
        .string => |s| s,
        else => {
            common.reportLoadError(SCOPE, path, "local source path 必须是字符串", .{});
            return error.InvalidLocalPath;
        },
    };
    var local = types.LocalSource{ .path = try allocator.dupe(u8, path_raw) };
    if (source_obj.get("auto_reload")) |value| {
        if (value != .bool) {
            var buf: [common.MAX_PATH_BUF]u8 = undefined;
            common.reportLoadError(SCOPE, common.formatPath(&buf, path, "auto_reload", .{}), "local source auto_reload 必须是布尔值", .{});
            return error.InvalidResourceSource;
        }
        local.auto_reload = value.bool;
    }
    local.watch_interval = try optionalString(source_obj, allocator, path, "local", "watch_interval");
    return .{ .local = local };
}

fn optionalString(obj: std.json.ObjectMap, allocator: std.mem.Allocator, path: []const u8, comptime kind: []const u8, comptime field: []const u8) !?[]const u8 {
    const value = obj.get(field) orelse return null;
    return switch (value) {
        .null => null,
        .string => |text| try allocator.dupe(u8, text),
        else => {
            var buf: [common.MAX_PATH_BUF]u8 = undefined;
            common.reportLoadError(SCOPE, common.formatPath(&buf, path, field, .{}), kind ++ " source " ++ field ++ " 必须是字符串或 null", .{});
            return error.InvalidResourceSource;
        },
    };
}

fn parseRemoteSource(source_obj: std.json.ObjectMap, allocator: std.mem.Allocator, path: []const u8) !types.ResourceSource {
    try common.requireKnownFields(types.RemoteSource, SCOPE, source_obj, path);
    const url_raw = switch (source_obj.get("url") orelse {
        common.reportLoadError(SCOPE, path, "remote source 缺少 url 字段", .{});
        return error.MissingRemoteUrl;
    }) {
        .string => |s| s,
        else => {
            common.reportLoadError(SCOPE, path, "remote source url 必须是字符串", .{});
            return error.InvalidRemoteUrl;
        },
    };
    var remote = types.RemoteSource{ .url = try allocator.dupe(u8, url_raw) };
    if (source_obj.get("update_interval")) |update_val| remote.update_interval = switch (update_val) {
        .string => |s| try allocator.dupe(u8, s),
        .integer => |n| int_blk: {
            if (n == 0) break :int_blk "0";
            common.reportLoadError(SCOPE, path, "remote source update_interval 为整数时仅支持 0（表示关闭自动更新）", .{});
            return error.InvalidUpdateInterval;
        },
        else => {
            common.reportLoadError(SCOPE, path, "remote source update_interval 必须是字符串或整数 0", .{});
            return error.InvalidUpdateInterval;
        },
    };
    remote.cache_path = try optionalString(source_obj, allocator, path, "remote", "cache_path");
    remote.timeout = try optionalString(source_obj, allocator, path, "remote", "timeout");
    if (source_obj.get("retry")) |retry| {
        var buf: [common.MAX_PATH_BUF]u8 = undefined;
        const retry_path = common.formatPath(&buf, path, "retry", .{});
        if (retry != .integer) {
            common.reportLoadError(SCOPE, retry_path, "remote source retry 必须是整数", .{});
            return error.InvalidResourceSource;
        }
        remote.retry = std.math.cast(u32, retry.integer) orelse {
            common.reportLoadError(SCOPE, retry_path, "remote source retry 必须在 u32 范围内", .{});
            return error.InvalidResourceSource;
        };
    }
    if (source_obj.get("proxy")) |value| remote.proxy = try parseRemoteProxy(value, allocator, path);
    return .{ .remote = remote };
}

fn parseRemoteProxy(proxy_val: std.json.Value, allocator: std.mem.Allocator, path: []const u8) !?types.ProxyConfig {
    if (proxy_val == .null) return null;
    var buf: [common.MAX_PATH_BUF]u8 = undefined;
    const proxy_path = common.formatPath(&buf, path, "proxy", .{});
    if (proxy_val != .object) {
        common.reportLoadError(SCOPE, proxy_path, "remote source proxy 必须是对象或 null", .{});
        return error.InvalidResourceSource;
    }
    return std.json.parseFromValueLeaky(types.ProxyConfig, allocator, proxy_val, .{}) catch |err| {
        common.reportLoadError(SCOPE, proxy_path, "remote source proxy 配置解析失败: {any}", .{err});
        return error.InvalidResourceSource;
    };
}
