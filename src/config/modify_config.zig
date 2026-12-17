// config/modify_config.zig - modify action config parsing

const std = @import("std");
const types = @import("types.zig");
const common = @import("diagnostics.zig");
const edns_config = @import("edns_config.zig");

const SCOPE = "config.parser";

pub fn freeModifyAction(allocator: std.mem.Allocator, modify: *const types.ModifyAction) void {
    if (modify.set) |set| {
        if (set.rdata) |rdata| {
            if (rdata.addr) |addr| allocator.free(addr);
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

            // 同一字段不能同时出现在 set 与 remove，避免语义冲突。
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
    var has_any_field = false;
    errdefer {
        if (set.rdata) |rdata| {
            if (rdata.addr) |addr| allocator.free(addr);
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
            has_any_field = true;
        } else if (std.mem.eql(u8, key, "rdata")) {
            if (field_val != .object) {
                var pbuf: [common.MAX_PATH_BUF]u8 = undefined;
                common.reportLoadError(SCOPE, common.formatPath(&pbuf, path, "rdata", .{}), "必须是对象", .{});
                return error.InvalidRdataModify;
            }
            var pbuf: [common.MAX_PATH_BUF]u8 = undefined;
            set.rdata = try parseRdataModify(field_val.object, allocator, common.formatPath(&pbuf, path, "rdata", .{}));
            has_any_field = true;
        } else {
            common.reportLoadError(SCOPE, path, "modify.set 不支持字段 \"{s}\"（仅允许 edns/rdata）", .{key});
            return error.InvalidModifyAction;
        }
    }

    if (!has_any_field) {
        common.reportLoadError(SCOPE, path, "modify.set 必须至少包含一个字段（edns、rdata）", .{});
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

/// 解析 RDATA Modify
pub fn parseRdataModify(obj: std.json.ObjectMap, allocator: std.mem.Allocator, path: []const u8) !types.RdataModify {
    var rdata_modify = types.RdataModify{};
    var has_any_field = false;
    errdefer if (rdata_modify.addr) |addr| allocator.free(addr);
    try common.requireOnlyKnownFields(SCOPE, obj, path, .{ "addr", "ttl" }, "modify.set.rdata");

    if (obj.get("addr")) |addr_val| {
        var pbuf: [common.MAX_PATH_BUF]u8 = undefined;
        const addr_path = common.formatPath(&pbuf, path, "addr", .{});
        rdata_modify.addr = try common.parseStringArray(SCOPE, addr_val, allocator, addr_path);
        has_any_field = true;
    }

    if (obj.get("ttl")) |ttl_val| {
        switch (ttl_val) {
            .number_string => |ns| {
                rdata_modify.ttl = std.fmt.parseInt(u32, ns, 10) catch {
                    var pbuf: [common.MAX_PATH_BUF]u8 = undefined;
                    common.reportLoadError(SCOPE, common.formatPath(&pbuf, path, "ttl", .{}), "必须是有效的 u32 数字", .{});
                    return error.InvalidTTL;
                };
                has_any_field = true;
            },
            .integer => |i| {
                if (i < 0 or i > std.math.maxInt(u32)) {
                    var pbuf: [common.MAX_PATH_BUF]u8 = undefined;
                    common.reportLoadError(SCOPE, common.formatPath(&pbuf, path, "ttl", .{}), "TTL 必须在 u32 范围内", .{});
                    return error.InvalidTTL;
                }
                rdata_modify.ttl = @intCast(i);
                has_any_field = true;
            },
            else => {
                var pbuf: [common.MAX_PATH_BUF]u8 = undefined;
                common.reportLoadError(SCOPE, common.formatPath(&pbuf, path, "ttl", .{}), "必须是数字", .{});
                return error.InvalidTTL;
            },
        }
    }

    if (!has_any_field) {
        common.reportLoadError(SCOPE, path, "rdata modify 必须至少包含一个字段（addr、ttl）", .{});
        return error.EmptyRdataModify;
    }

    return rdata_modify;
}
