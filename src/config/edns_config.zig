// config/edns_config.zig - EDNS rule match and modify config parsing

const std = @import("std");
const types = @import("types.zig");
const common = @import("diagnostics.zig");

const SCOPE = "config.parser";

/// 解析 EDNS 值匹配（仅支持 dnssec_ok）
pub fn parseEdnsMatch(val: std.json.Value, path: []const u8) !types.EdnsValueMatch {
    const obj = switch (val) {
        .object => |o| o,
        else => {
            common.reportLoadError(SCOPE, path, "edns 必须是对象（值匹配仅支持 dnssec_ok）", .{});
            return error.InvalidEdnsMatch;
        },
    };

    var match = types.EdnsValueMatch{};
    var has_any_field = false;

    var it = obj.iterator();
    while (it.next()) |entry| {
        const key = entry.key_ptr.*;
        const field_val = entry.value_ptr.*;

        if (std.mem.eql(u8, key, "dnssec_ok")) {
            if (field_val != .bool) {
                var pbuf: [common.MAX_PATH_BUF]u8 = undefined;
                common.reportLoadError(SCOPE, common.formatPath(&pbuf, path, "dnssec_ok", .{}), "必须是布尔值", .{});
                return error.InvalidEdnsMatch;
            }
            match.dnssec_ok = field_val.bool;
            has_any_field = true;
            continue;
        }

        common.reportLoadError(SCOPE, path, "edns 值匹配不支持字段 \"{s}\"（仅允许 dnssec_ok）", .{key});
        return error.InvalidEdnsMatch;
    }

    if (!has_any_field) {
        common.reportLoadError(SCOPE, path, "edns 值匹配至少需要 dnssec_ok 字段", .{});
        return error.InvalidEdnsMatch;
    }

    return match;
}

pub fn parseEdnsExists(val: std.json.Value, path: []const u8) !types.EdnsExists {
    switch (val) {
        .bool => |b| return types.EdnsExists{ .present = b },
        .object => |obj| {
            var fields = types.EdnsExistsFields{};
            var has_any_field = false;

            var it = obj.iterator();
            while (it.next()) |entry| {
                const key = entry.key_ptr.*;
                const field_val = entry.value_ptr.*;

                if (field_val != .bool) {
                    var pbuf: [common.MAX_PATH_BUF]u8 = undefined;
                    common.reportLoadError(SCOPE, common.formatPath(&pbuf, path, "{s}", .{key}), "必须是布尔值", .{});
                    return error.InvalidMatchFormat;
                }

                if (std.mem.eql(u8, key, "ecs")) {
                    fields.ecs = field_val.bool;
                    has_any_field = true;
                } else if (std.mem.eql(u8, key, "cookie")) {
                    fields.cookie = field_val.bool;
                    has_any_field = true;
                } else if (std.mem.eql(u8, key, "padding")) {
                    fields.padding = field_val.bool;
                    has_any_field = true;
                } else {
                    common.reportLoadError(SCOPE, path, "exists.edns 不支持字段 \"{s}\"（仅允许 ecs/cookie/padding）", .{key});
                    return error.InvalidMatchFormat;
                }
            }

            if (!has_any_field) {
                common.reportLoadError(SCOPE, path, "exists.edns 对象至少需要 ecs/cookie/padding 之一", .{});
                return error.InvalidMatchFormat;
            }

            return types.EdnsExists{ .fields = fields };
        },
        else => {
            common.reportLoadError(SCOPE, path, "exists.edns 必须是布尔值或对象", .{});
            return error.InvalidMatchFormat;
        },
    }
}

/// Parses modify.set.edns configuration.
pub fn parseEdnsSet(obj: std.json.ObjectMap, path: []const u8) !types.EdnsSet {
    var edns_set = types.EdnsSet{};
    var has_any_field = false;

    var it = obj.iterator();
    while (it.next()) |entry| {
        const key = entry.key_ptr.*;
        const field_val = entry.value_ptr.*;

        if (!std.mem.eql(u8, key, "ecs")) {
            common.reportLoadError(SCOPE, path, "modify.set.edns 不支持字段 \"{s}\"（仅允许 ecs）", .{key});
            return error.InvalidEdnsModify;
        }
        switch (field_val) {
            .string => |str| {
                edns_set.ecs = str;
                has_any_field = true;
            },
            else => {
                var pbuf: [common.MAX_PATH_BUF]u8 = undefined;
                common.reportLoadError(SCOPE, common.formatPath(&pbuf, path, "ecs", .{}), "必须是 CIDR 字符串；删除请使用 modify.remove", .{});
                return error.InvalidEcsModify;
            },
        }
    }

    if (!has_any_field) {
        common.reportLoadError(SCOPE, path, "modify.set.edns 必须至少包含一个字段（ecs）", .{});
        return error.EmptyEdnsModify;
    }

    return edns_set;
}
