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

    const resource_type = if (std.mem.eql(u8, type_str, "inline"))
        types.ResourceType.@"inline"
    else if (std.mem.eql(u8, type_str, "local"))
        types.ResourceType.local
    else if (std.mem.eql(u8, type_str, "remote"))
        types.ResourceType.remote
    else {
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

    const resource_format = if (std.mem.eql(u8, format_str, "hosts"))
        types.ResourceFormat.hosts
    else if (std.mem.eql(u8, format_str, "domain_list"))
        types.ResourceFormat.domain_list
    else if (std.mem.eql(u8, format_str, "addr_list"))
        types.ResourceFormat.addr_list
    else if (std.mem.eql(u8, format_str, "sing_box"))
        types.ResourceFormat.sing_box
    else if (std.mem.eql(u8, format_str, "adguard"))
        types.ResourceFormat.adguard
    else if (std.mem.eql(u8, format_str, "zone_file"))
        types.ResourceFormat.zone_file
    else {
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
    switch (resource_type) {
        .@"inline" => try common.requireKnownFields(types.InlineSource, SCOPE, source_obj, source_path),
        .local => try common.requireKnownFields(types.LocalSource, SCOPE, source_obj, source_path),
        .remote => try common.requireKnownFields(types.RemoteSource, SCOPE, source_obj, source_path),
    }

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
    const auto_reload = if (source_obj.get("auto_reload")) |reload_val|
        switch (reload_val) {
            .bool => |b| b,
            else => {
                var pbuf_reload: [common.MAX_PATH_BUF]u8 = undefined;
                common.reportLoadError(SCOPE, common.formatPath(&pbuf_reload, path, "auto_reload", .{}), "local source auto_reload 必须是布尔值", .{});
                return error.InvalidResourceSource;
            },
        }
    else
        false;
    const watch_interval: ?[]const u8 = if (source_obj.get("watch_interval")) |interval_val|
        switch (interval_val) {
            .string => |s| try allocator.dupe(u8, s),
            .null => null,
            else => {
                var pbuf_interval: [common.MAX_PATH_BUF]u8 = undefined;
                common.reportLoadError(SCOPE, common.formatPath(&pbuf_interval, path, "watch_interval", .{}), "local source watch_interval 必须是字符串或 null", .{});
                return error.InvalidResourceSource;
            },
        }
    else
        null;
    return .{
        .local = .{
            .path = try allocator.dupe(u8, path_raw),
            .auto_reload = auto_reload,
            .watch_interval = watch_interval,
        },
    };
}

fn parseRemoteSource(source_obj: std.json.ObjectMap, allocator: std.mem.Allocator, path: []const u8) !types.ResourceSource {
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
    const update_interval: []const u8 = if (source_obj.get("update_interval")) |update_val| switch (update_val) {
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
    } else "1d";
    const cache_path: ?[]const u8 = if (source_obj.get("cache_path")) |cache_val|
        switch (cache_val) {
            .string => |s| try allocator.dupe(u8, s),
            .null => null,
            else => {
                var pbuf_cache: [common.MAX_PATH_BUF]u8 = undefined;
                common.reportLoadError(SCOPE, common.formatPath(&pbuf_cache, path, "cache_path", .{}), "remote source cache_path 必须是字符串或 null", .{});
                return error.InvalidResourceSource;
            },
        }
    else
        null;
    const timeout: ?[]const u8 = if (source_obj.get("timeout")) |timeout_val|
        switch (timeout_val) {
            .string => |s| try allocator.dupe(u8, s),
            .null => null,
            else => {
                var pbuf_timeout: [common.MAX_PATH_BUF]u8 = undefined;
                common.reportLoadError(SCOPE, common.formatPath(&pbuf_timeout, path, "timeout", .{}), "remote source timeout 必须是字符串或 null", .{});
                return error.InvalidResourceSource;
            },
        }
    else
        null;
    const retry: u32 = if (source_obj.get("retry")) |retry_val|
        switch (retry_val) {
            .integer => |n| retry_blk: {
                if (n < 0 or n > std.math.maxInt(u32)) {
                    var pbuf_retry: [common.MAX_PATH_BUF]u8 = undefined;
                    common.reportLoadError(SCOPE, common.formatPath(&pbuf_retry, path, "retry", .{}), "remote source retry 必须在 u32 范围内", .{});
                    return error.InvalidResourceSource;
                }
                break :retry_blk @as(u32, @intCast(n));
            },
            else => {
                var pbuf_retry: [common.MAX_PATH_BUF]u8 = undefined;
                common.reportLoadError(SCOPE, common.formatPath(&pbuf_retry, path, "retry", .{}), "remote source retry 必须是整数", .{});
                return error.InvalidResourceSource;
            },
        }
    else
        0;
    const proxy = if (source_obj.get("proxy")) |proxy_val|
        try parseRemoteProxy(proxy_val, allocator, path)
    else
        null;

    return .{
        .remote = .{
            .url = try allocator.dupe(u8, url_raw),
            .update_interval = update_interval,
            .cache_path = cache_path,
            .timeout = timeout,
            .retry = retry,
            .proxy = proxy,
        },
    };
}

fn parseRemoteProxy(proxy_val: std.json.Value, allocator: std.mem.Allocator, path: []const u8) !?types.ProxyConfig {
    return switch (proxy_val) {
        .null => null,
        .object => |proxy_obj| blk: {
            var pbuf_proxy: [common.MAX_PATH_BUF]u8 = undefined;
            const proxy_path = common.formatPath(&pbuf_proxy, path, "proxy", .{});
            try common.requireKnownFields(types.ProxyConfig, SCOPE, proxy_obj, proxy_path);
            const parsed = std.json.parseFromValueLeaky(types.ProxyConfig, allocator, proxy_val, .{
                .allocate = .alloc_always,
            }) catch |err| {
                common.reportLoadError(SCOPE, proxy_path, "remote source proxy 配置解析失败: {any}", .{err});
                return error.InvalidResourceSource;
            };
            break :blk parsed;
        },
        else => {
            var pbuf_proxy: [common.MAX_PATH_BUF]u8 = undefined;
            common.reportLoadError(SCOPE, common.formatPath(&pbuf_proxy, path, "proxy", .{}), "remote source proxy 必须是对象或 null", .{});
            return error.InvalidResourceSource;
        },
    };
}
