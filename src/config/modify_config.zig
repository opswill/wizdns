// config/modify_config.zig - modify action config parsing

const std = @import("std");
const types = @import("types.zig");
const common = @import("diagnostics.zig");
const edns_config = @import("edns_config.zig");

const SCOPE = "config.parser";

pub fn freeModifyAction(allocator: std.mem.Allocator, modify: *const types.ModifyAction) void {
    if (modify.set) |set| {
        if (set.rdata) |rdata| {
            allocator.free(rdata.addr);
        }
    }
}

/// Parses modify action configuration.
pub fn parseModifyAction(val: std.json.Value, allocator: std.mem.Allocator, path: []const u8) !types.ModifyAction {
    var modify = types.ModifyAction{};
    errdefer freeModifyAction(allocator, &modify);

    switch (val) {
        .object => |obj| {
            try common.requireOnlyKnownFields(SCOPE, obj, path, .{ "set", "remove" }, "modify");
            if (obj.get("set")) |set_val| {
                if (set_val != .object) {
                    var pbuf: [common.MAX_PATH_BUF]u8 = undefined;
                    common.reportLoadError(SCOPE, common.formatPath(&pbuf, path, "set", .{}), "必须是对象", .{});
                    return error.InvalidModifyAction;
                }
                var pbuf: [common.MAX_PATH_BUF]u8 = undefined;
                modify.set = try parseModifySet(set_val.object, allocator, common.formatPath(&pbuf, path, "set", .{}));
            }

            if (obj.get("remove")) |remove_val| {
                var pbuf: [common.MAX_PATH_BUF]u8 = undefined;
                modify.remove = try parseModifyRemove(remove_val, common.formatPath(&pbuf, path, "remove", .{}));
            }

            if (modify.set == null and modify.remove == null) {
                common.reportLoadError(SCOPE, path, "modify 必须至少包含一个字段（set、remove）", .{});
                return error.EmptyModifyAction;
            }

            if (modify.set) |set| {
                if (set.edns) |edns_set| {
                    if (edns_set.ecs != null and modify.remove != null and modify.remove.?.edns_ecs) {
                        var pbuf: [common.MAX_PATH_BUF]u8 = undefined;
                        common.reportLoadError(SCOPE, common.formatPath(&pbuf, path, "set.edns.ecs", .{}), "不能与 remove 中的 edns.ecs 同时出现", .{});
                        return error.ModifyConflict;
                    }
                }
            }
        },
        else => {
            common.reportLoadError(SCOPE, path, "modify 必须是对象", .{});
            return error.InvalidModifyAction;
        },
    }

    return modify;
}

fn parseModifySet(obj: std.json.ObjectMap, allocator: std.mem.Allocator, path: []const u8) !types.ModifySet {
    var set = types.ModifySet{};
    errdefer {
        if (set.rdata) |rdata| {
            allocator.free(rdata.addr);
        }
    }

    var it = obj.iterator();
    while (it.next()) |entry| {
        const key = entry.key_ptr.*;
        const field_val = entry.value_ptr.*;
        if (std.mem.eql(u8, key, "edns")) {
            if (field_val != .object) {
                var pbuf: [common.MAX_PATH_BUF]u8 = undefined;
                common.reportLoadError(SCOPE, common.formatPath(&pbuf, path, "edns", .{}), "必须是对象", .{});
                return error.InvalidEdnsModify;
            }
            var pbuf: [common.MAX_PATH_BUF]u8 = undefined;
            set.edns = try edns_config.parseEdnsSet(field_val.object, common.formatPath(&pbuf, path, "edns", .{}));
        } else if (std.mem.eql(u8, key, "cache")) {
            if (field_val != .bool) {
                var buf: [common.MAX_PATH_BUF]u8 = undefined;
                common.reportLoadError(SCOPE, common.formatPath(&buf, path, "cache", .{}), "必须是布尔值", .{});
                return error.InvalidModifyCacheType;
            }
            set.cache = field_val.bool;
        } else if (std.mem.eql(u8, key, "ttl")) {
            if (field_val != .integer or field_val.integer < 0 or field_val.integer > @import("../wire/dns/response_record.zig").MAX_TTL) {
                var buf: [common.MAX_PATH_BUF]u8 = undefined;
                common.reportLoadError(SCOPE, common.formatPath(&buf, path, "ttl", .{}), "TTL 必须为 0 到 2147483647 的整数", .{});
                return error.InvalidTTL;
            }
            set.ttl = @intCast(field_val.integer);
        } else if (std.mem.eql(u8, key, "rdata")) {
            if (field_val != .object) {
                var pbuf: [common.MAX_PATH_BUF]u8 = undefined;
                common.reportLoadError(SCOPE, common.formatPath(&pbuf, path, "rdata", .{}), "必须是对象", .{});
                return error.InvalidRdataModify;
            }
            var pbuf: [common.MAX_PATH_BUF]u8 = undefined;
            set.rdata = try parseRdataModify(field_val.object, allocator, common.formatPath(&pbuf, path, "rdata", .{}));
        } else {
            common.reportLoadError(SCOPE, path, "modify.set 不支持字段 \"{s}\"（仅允许 edns/rdata/ttl/cache）", .{key});
            return error.InvalidModifyAction;
        }
    }

    if (obj.count() == 0) {
        common.reportLoadError(SCOPE, path, "modify.set 必须至少包含一个字段（edns、rdata、ttl、cache）", .{});
        return error.EmptyModifySet;
    }

    return set;
}

fn parseModifyRemove(val: std.json.Value, path: []const u8) !types.ModifyRemove {
    var remove = types.ModifyRemove{};

    switch (val) {
        .array => |arr| {
            if (arr.items.len == 0) {
                common.reportLoadError(SCOPE, path, "modify.remove 不能为空数组", .{});
                return error.EmptyModifyRemove;
            }

            for (arr.items, 0..) |item, i| {
                var pbuf: [common.MAX_PATH_BUF]u8 = undefined;
                const item_path = common.formatIndexPath(&pbuf, path, "[{d}]", .{i});

                const path_str = switch (item) {
                    .string => |s| s,
                    else => {
                        common.reportLoadError(SCOPE, item_path, "必须是字符串路径", .{});
                        return error.InvalidModifyRemovePath;
                    },
                };

                if (!std.mem.eql(u8, path_str, "edns.ecs")) {
                    common.reportLoadError(SCOPE, item_path, "仅支持路径 edns.ecs", .{});
                    return error.InvalidModifyRemovePath;
                }
                if (remove.edns_ecs) {
                    common.reportLoadError(SCOPE, item_path, "remove 路径重复: edns.ecs", .{});
                    return error.DuplicateModifyRemovePath;
                }
                remove.edns_ecs = true;
            }
        },
        else => {
            common.reportLoadError(SCOPE, path, "modify.remove 必须是字符串数组", .{});
            return error.InvalidModifyRemove;
        },
    }

    return remove;
}

fn parseRdataModify(obj: std.json.ObjectMap, allocator: std.mem.Allocator, path: []const u8) !types.RdataModify {
    try common.requireOnlyKnownFields(SCOPE, obj, path, .{"addr"}, "modify.set.rdata");
    const addr = obj.get("addr") orelse {
        common.reportLoadError(SCOPE, path, "缺少 addr 字段", .{});
        return error.EmptyRdataModify;
    };
    var buf: [common.MAX_PATH_BUF]u8 = undefined;
    return .{ .addr = try common.parseStringArray(SCOPE, addr, allocator, common.formatPath(&buf, path, "addr", .{})) };
}
