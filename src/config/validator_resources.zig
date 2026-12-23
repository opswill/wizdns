// Resource validation helpers for config validator.

const std = @import("std");
const types = @import("types.zig");
const common = @import("diagnostics.zig");
const validator_proxy = @import("validator_proxy.zig");
const duration = @import("../runtime/duration.zig");

const SCOPE = "config.validator";

fn reportError(path: []const u8, comptime fmt: []const u8, args: anytype) void {
    common.reportLoadError(SCOPE, path, fmt, args);
}

fn isValidInterval(value: []const u8, allow_zero: bool) bool {
    if (std.mem.eql(u8, value, "0")) return allow_zero;
    if (value.len == 0 or value[0] == '0') return false;
    _ = duration.parseIntervalSeconds(value) catch return false;
    return true;
}

fn isValidTimeout(value: []const u8) bool {
    if (value.len == 0 or value[0] == '0') return false;
    _ = duration.parseTimeoutMilliseconds(value) catch return false;
    return true;
}

pub fn validateResources(cfg: *const types.Config, resource_format_map: *std.StringHashMap(types.ResourceFormat)) !void {
    for (cfg.resources, 0..) |res, i| {
        if (res.name.len == 0) {
            var pbuf: [common.MAX_PATH_BUF]u8 = undefined;
            const path = std.mem.print(&pbuf, "resources[{d}].name", .{i}) catch "resources";
            reportError(path, "resource 名称不能为空", .{});
            return error.EmptyResourceName;
        }
        if (resource_format_map.contains(res.name)) {
            var pbuf: [common.MAX_PATH_BUF]u8 = undefined;
            const res_path = std.mem.print(&pbuf, "resources[{d}]", .{i}) catch "resources";
            reportError(res_path, "重复的 resource 名称: {s}", .{res.name});
            return error.DuplicateResourceName;
        }
        try resource_format_map.put(res.name, res.format);

        switch (res.source) {
            .@"inline" => |src| {
                if (src.data.len == 0) {
                    reportResourceFieldError(i, "source.data", "资源 '{s}' 的 inline 数据不能为空", .{res.name});
                    return error.EmptyInlineData;
                }
            },
            .local => |src| {
                if (src.path.len == 0) {
                    reportResourceFieldError(i, "source.path", "资源 '{s}' 的 local path 不能为空", .{res.name});
                    return error.EmptyLocalPath;
                }
                if (src.watch_interval) |interval| {
                    if (!isValidInterval(interval, false)) {
                        reportResourceFieldError(i, "source.watch_interval", "资源 '{s}' 的 watch_interval 无效: {s}", .{ res.name, interval });
                        return error.InvalidResourceInterval;
                    }
                }
            },
            .remote => |src| {
                if (src.url.len == 0) {
                    reportResourceFieldError(i, "source.url", "资源 '{s}' 的 remote url 不能为空", .{res.name});
                    return error.EmptyRemoteUrl;
                }
                const uri = std.Uri.parse(src.url) catch {
                    reportResourceFieldError(i, "source.url", "资源 '{s}' 的 remote url 无效", .{res.name});
                    return error.InvalidResourceUrl;
                };
                const valid_scheme = std.ascii.eqlIgnoreCase(uri.scheme, "http") or std.ascii.eqlIgnoreCase(uri.scheme, "https");
                const has_host = if (uri.host) |h| !h.isEmpty() else false;
                if (!valid_scheme or !has_host) {
                    reportResourceFieldError(i, "source.url", "资源 '{s}' 的 remote url 仅支持含有效主机的 http/https", .{res.name});
                    return error.InvalidResourceUrl;
                }
                if (src.cache_path) |cache_path| {
                    if (cache_path.len == 0) {
                        reportResourceFieldError(i, "source.cache_path", "资源 '{s}' 的 cache_path 不能为空字符串", .{res.name});
                        return error.InvalidResourceCachePath;
                    }
                }
                if (!isValidInterval(src.update_interval, true)) {
                    reportResourceFieldError(i, "source.update_interval", "资源 '{s}' 的 update_interval 无效: {s}", .{ res.name, src.update_interval });
                    return error.InvalidResourceInterval;
                }
                if (src.timeout) |timeout| {
                    if (!isValidTimeout(timeout)) {
                        reportResourceFieldError(i, "source.timeout", "资源 '{s}' 的 timeout 无效: {s}", .{ res.name, timeout });
                        return error.InvalidResourceTimeout;
                    }
                }
                try validateRemoteProxy(src.proxy, i);
            },
        }
    }
}

fn reportResourceFieldError(index: usize, comptime field: []const u8, comptime fmt: []const u8, args: anytype) void {
    var pbuf: [common.MAX_PATH_BUF]u8 = undefined;
    const path = std.mem.print(&pbuf, "resources[{d}]." ++ field, .{index}) catch "resources";
    reportError(path, fmt, args);
}

fn validateRemoteProxy(proxy_opt: ?types.ProxyConfig, index: usize) !void {
    const proxy = proxy_opt orelse return;
    var path_buf: [common.MAX_PATH_BUF]u8 = undefined;
    const path = std.mem.print(&path_buf, "resources[{d}].source.proxy", .{index}) catch "resources";
    try validator_proxy.validate(proxy, path);
}
