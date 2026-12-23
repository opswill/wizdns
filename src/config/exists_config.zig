// config/exists_config.zig - request and response exists match parsing

const std = @import("std");
const types = @import("types.zig");
const common = @import("diagnostics.zig");
const edns_config = @import("edns_config.zig");

const SCOPE = "config.parser";

pub fn parseRequestExistsMatch(val: std.json.Value, path: []const u8) !types.RequestExistsMatch {
    const obj = switch (val) {
        .object => |o| o,
        else => {
            common.reportLoadError(SCOPE, path, "exists 必须是对象", .{});
            return error.InvalidMatchFormat;
        },
    };

    var exists = types.RequestExistsMatch{};

    var it = obj.iterator();
    while (it.next()) |entry| {
        const key = entry.key_ptr.*;
        const field_val = entry.value_ptr.*;

        if (std.mem.eql(u8, key, "edns")) {
            var pbuf: [common.MAX_PATH_BUF]u8 = undefined;
            const edns_path = common.formatPath(&pbuf, path, "edns", .{});
            exists.edns = try edns_config.parseEdnsExists(field_val, edns_path);
        } else if (std.mem.eql(u8, key, "mark")) {
            exists.mark = try parseBool(field_val, path, key);
        } else {
            common.reportLoadError(SCOPE, path, "request.match.exists 不支持字段 \"{s}\"（仅允许 edns/mark）", .{key});
            return error.InvalidMatchFormat;
        }
    }

    if (obj.count() == 0) {
        common.reportLoadError(SCOPE, path, "request.match.exists 至少需要 edns/mark 之一", .{});
        return error.InvalidMatchFormat;
    }

    return exists;
}

pub fn parseResponseExistsMatch(val: std.json.Value, path: []const u8) !types.ResponseExistsMatch {
    const obj = switch (val) {
        .object => |o| o,
        else => {
            common.reportLoadError(SCOPE, path, "exists 必须是对象", .{});
            return error.InvalidMatchFormat;
        },
    };

    var exists = types.ResponseExistsMatch{};

    var it = obj.iterator();
    while (it.next()) |entry| {
        const key = entry.key_ptr.*;
        const field_val = entry.value_ptr.*;

        if (std.mem.eql(u8, key, "answer")) {
            exists.answer = try parseBool(field_val, path, key);
        } else if (std.mem.eql(u8, key, "authority")) {
            exists.authority = try parseBool(field_val, path, key);
        } else if (std.mem.eql(u8, key, "additional")) {
            exists.additional = try parseBool(field_val, path, key);
        } else if (std.mem.eql(u8, key, "edns")) {
            var pbuf: [common.MAX_PATH_BUF]u8 = undefined;
            const edns_path = common.formatPath(&pbuf, path, "edns", .{});
            exists.edns = try edns_config.parseEdnsExists(field_val, edns_path);
        } else {
            common.reportLoadError(SCOPE, path, "response.match.exists 不支持字段 \"{s}\"（仅允许 answer/authority/additional/edns）", .{key});
            return error.InvalidMatchFormat;
        }
    }

    if (obj.count() == 0) {
        common.reportLoadError(SCOPE, path, "response.match.exists 至少需要 answer/authority/additional/edns 之一", .{});
        return error.InvalidMatchFormat;
    }

    return exists;
}

fn parseBool(value: std.json.Value, path: []const u8, key: []const u8) !bool {
    if (value == .bool) return value.bool;
    var buf: [common.MAX_PATH_BUF]u8 = undefined;
    common.reportLoadError(SCOPE, common.formatPath(&buf, path, "{s}", .{key}), "必须是布尔值", .{});
    return error.InvalidMatchFormat;
}
