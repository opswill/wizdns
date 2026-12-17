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
    var has_any_field = false;

    var it = obj.iterator();
    while (it.next()) |entry| {
        const key = entry.key_ptr.*;
        const field_val = entry.value_ptr.*;

        if (std.mem.eql(u8, key, "edns")) {
            var pbuf: [common.MAX_PATH_BUF]u8 = undefined;
            const edns_path = common.formatPath(&pbuf, path, "edns", .{});
            exists.edns = try edns_config.parseEdnsExists(field_val, edns_path);
            has_any_field = true;
        } else if (std.mem.eql(u8, key, "mark")) {
            if (field_val != .bool) {
                var pbuf: [common.MAX_PATH_BUF]u8 = undefined;
                common.reportLoadError(SCOPE, common.formatPath(&pbuf, path, "mark", .{}), "必须是布尔值", .{});
                return error.InvalidMatchFormat;
            }
            exists.mark = field_val.bool;
            has_any_field = true;
        } else {
            common.reportLoadError(SCOPE, path, "request.match.exists 不支持字段 \"{s}\"（仅允许 edns/mark）", .{key});
            return error.InvalidMatchFormat;
        }
    }

    if (!has_any_field) {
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
    var has_any_field = false;

    var it = obj.iterator();
    while (it.next()) |entry| {
        const key = entry.key_ptr.*;
        const field_val = entry.value_ptr.*;

        if (std.mem.eql(u8, key, "answer")) {
            if (field_val != .bool) {
                var pbuf: [common.MAX_PATH_BUF]u8 = undefined;
                common.reportLoadError(SCOPE, common.formatPath(&pbuf, path, "answer", .{}), "必须是布尔值", .{});
                return error.InvalidMatchFormat;
            }
            exists.answer = field_val.bool;
            has_any_field = true;
        } else if (std.mem.eql(u8, key, "authority")) {
            if (field_val != .bool) {
                var pbuf: [common.MAX_PATH_BUF]u8 = undefined;
                common.reportLoadError(SCOPE, common.formatPath(&pbuf, path, "authority", .{}), "必须是布尔值", .{});
                return error.InvalidMatchFormat;
            }
            exists.authority = field_val.bool;
            has_any_field = true;
        } else if (std.mem.eql(u8, key, "additional")) {
            if (field_val != .bool) {
                var pbuf: [common.MAX_PATH_BUF]u8 = undefined;
                common.reportLoadError(SCOPE, common.formatPath(&pbuf, path, "additional", .{}), "必须是布尔值", .{});
                return error.InvalidMatchFormat;
            }
            exists.additional = field_val.bool;
            has_any_field = true;
        } else if (std.mem.eql(u8, key, "edns")) {
            var pbuf: [common.MAX_PATH_BUF]u8 = undefined;
            const edns_path = common.formatPath(&pbuf, path, "edns", .{});
            exists.edns = try edns_config.parseEdnsExists(field_val, edns_path);
            has_any_field = true;
        } else {
            common.reportLoadError(SCOPE, path, "response.match.exists 不支持字段 \"{s}\"（仅允许 answer/authority/additional/edns）", .{key});
            return error.InvalidMatchFormat;
        }
    }

    if (!has_any_field) {
        common.reportLoadError(SCOPE, path, "response.match.exists 至少需要 answer/authority/additional/edns 之一", .{});
        return error.InvalidMatchFormat;
    }

    return exists;
}
