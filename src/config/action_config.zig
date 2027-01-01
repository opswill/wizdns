// config/action_config.zig - rule action config parsing

const std = @import("std");
const types = @import("types.zig");
const action_reply_config = @import("action_reply_config.zig");
const common = @import("diagnostics.zig");
const modify_config = @import("modify_config.zig");

const SCOPE = "config.parser";

fn freeAction(allocator: std.mem.Allocator, action: *const types.Action) void {
    switch (action.*) {
        .reply => |reply| action_reply_config.freeReplyAction(allocator, &reply),
        .modify => |modify| modify_config.freeModifyAction(allocator, &modify),
        else => {},
    }
}

pub fn freeActionItems(allocator: std.mem.Allocator, actions: []const types.Action) void {
    for (actions) |action| {
        freeAction(allocator, &action);
    }
}

pub fn parseActions(val: std.json.Value, allocator: std.mem.Allocator, path: []const u8) ![]const types.Action {
    if (val != .array) {
        common.reportLoadError(SCOPE, path, "必须是数组", .{});
        return error.InvalidActionsFormat;
    }
    const actions_array = val.array;
    var actions = try allocator.alloc(types.Action, actions_array.items.len);
    var parsed_count: usize = 0;
    errdefer allocator.free(actions);
    errdefer freeActionItems(allocator, actions[0..parsed_count]);

    for (actions_array.items, 0..) |action_val, i| {
        var pbuf: [common.MAX_PATH_BUF]u8 = undefined;
        const action_path = common.formatIndexPath(&pbuf, path, "[{d}]", .{i});
        const action_obj = switch (action_val) {
            .object => |o| o,
            else => {
                common.reportLoadError(SCOPE, action_path, "action 必须是对象", .{});
                return error.InvalidActionEntryType;
            },
        };
        _ = try common.requireExactlyOneKnownField(
            SCOPE,
            action_obj,
            action_path,
            .{ "forward", "reply", "reject", "accept", "modify", "continue" },
            "action",
            error.UnknownActionType,
            error.AmbiguousActionFormat,
        );

        if (action_obj.get("forward")) |fwd| {
            actions[i] = try parseForwardAction(fwd, action_path);
        } else if (action_obj.get("reply")) |rep| {
            actions[i] = types.Action{ .reply = try action_reply_config.parseReplyAction(rep, allocator, action_path) };
        } else if (action_obj.get("reject")) |rej| {
            actions[i] = try parseRejectAction(rej, action_path);
        } else if (action_obj.get("continue")) |cont_val| {
            actions[i] = types.Action{ .@"continue" = try parseContinueAction(cont_val, action_path) };
        } else if (action_obj.get("accept")) |accept_val| {
            try parseAcceptAction(accept_val, action_path);
            actions[i] = types.Action{ .accept = {} };
        } else if (action_obj.get("modify")) |modify_val| {
            var pbuf2: [common.MAX_PATH_BUF]u8 = undefined;
            const modify_path = common.formatPath(&pbuf2, action_path, "modify", .{});
            actions[i] = types.Action{ .modify = try modify_config.parseModifyAction(modify_val, allocator, modify_path) };
        } else {
            common.reportLoadError(SCOPE, action_path, "未知的 action 类型（必须包含 forward/reply/reject/accept/modify/continue 之一）", .{});
            return error.UnknownActionType;
        }

        parsed_count = i + 1;
    }

    return actions;
}

fn parseForwardAction(fwd: std.json.Value, action_path: []const u8) !types.Action {
    if (fwd != .object) {
        common.reportLoadError(SCOPE, action_path, "forward 必须是对象", .{});
        return error.InvalidForwardActionFormat;
    }
    try common.requireOnlyKnownFields(SCOPE, fwd.object, action_path, .{ "upstream", "cache" }, "forward");
    const upstream_val = fwd.object.get("upstream") orelse {
        common.reportLoadError(SCOPE, action_path, "forward 缺少 upstream 字段", .{});
        return error.MissingForwardUpstream;
    };
    if (upstream_val != .string) {
        var pbuf: [common.MAX_PATH_BUF]u8 = undefined;
        common.reportLoadError(SCOPE, common.formatPath(&pbuf, action_path, "forward.upstream", .{}), "必须是字符串", .{});
        return error.InvalidForwardUpstreamType;
    }
    const cache = if (fwd.object.get("cache")) |value| switch (value) {
        .bool => |enabled| enabled,
        else => {
            var buf: [common.MAX_PATH_BUF]u8 = undefined;
            common.reportLoadError(SCOPE, common.formatPath(&buf, action_path, "forward.cache", .{}), "必须是布尔值", .{});
            return error.InvalidForwardCacheType;
        },
    } else true;
    return .{ .forward = .{ .upstream = upstream_val.string, .cache = cache } };
}

fn parseRejectAction(rej: std.json.Value, action_path: []const u8) !types.Action {
    if (rej != .object) {
        common.reportLoadError(SCOPE, action_path, "reject 必须是对象", .{});
        return error.InvalidRejectActionFormat;
    }
    try common.requireOnlyKnownFields(SCOPE, rej.object, action_path, .{ "rcode", "drop" }, "reject");

    const rcode = if (rej.object.get("rcode")) |rcode_val| blk: {
        if (rcode_val != .string) {
            var pbuf: [common.MAX_PATH_BUF]u8 = undefined;
            common.reportLoadError(SCOPE, common.formatPath(&pbuf, action_path, "reject.rcode", .{}), "必须是字符串", .{});
            return error.InvalidRejectRcodeType;
        }
        break :blk rcode_val.string;
    } else null;

    const drop = if (rej.object.get("drop")) |drop_val| blk: {
        if (drop_val != .bool) {
            var pbuf: [common.MAX_PATH_BUF]u8 = undefined;
            common.reportLoadError(SCOPE, common.formatPath(&pbuf, action_path, "reject.drop", .{}), "必须是布尔值", .{});
            return error.InvalidRejectDropType;
        }
        if (!drop_val.bool) {
            var pbuf: [common.MAX_PATH_BUF]u8 = undefined;
            common.reportLoadError(SCOPE, common.formatPath(&pbuf, action_path, "reject.drop", .{}), "只能为 true；返回响应请使用 reject.rcode", .{});
            return error.InvalidRejectDropValue;
        }
        break :blk drop_val.bool;
    } else null;

    if (rcode == null and drop == null) {
        common.reportLoadError(SCOPE, action_path, "reject action 必须指定 rcode 或 drop 之一", .{});
        return error.EmptyRejectAction;
    }
    if (rcode != null and drop != null) {
        common.reportLoadError(SCOPE, action_path, "reject action 不能同时指定 rcode 和 drop", .{});
        return error.ConflictingRejectOptions;
    }

    return types.Action{ .reject = .{ .rcode = rcode, .drop = drop } };
}

fn parseContinueAction(cont_val: std.json.Value, action_path: []const u8) !types.ContinueAction {
    if (cont_val != .object) {
        var pbuf: [common.MAX_PATH_BUF]u8 = undefined;
        common.reportLoadError(SCOPE, common.formatPath(&pbuf, action_path, "continue", .{}), "continue 必须是对象", .{});
        return error.InvalidContinueActionFormat;
    }

    const obj = cont_val.object;
    try common.requireOnlyKnownFields(SCOPE, obj, action_path, .{"mark"}, "continue");
    const mark = if (obj.get("mark")) |mark_val| blk: {
        if (mark_val != .string) {
            var pbuf: [common.MAX_PATH_BUF]u8 = undefined;
            common.reportLoadError(SCOPE, common.formatPath(&pbuf, action_path, "continue.mark", .{}), "必须是字符串", .{});
            return error.InvalidContinueActionFormat;
        }
        break :blk mark_val.string;
    } else null;

    return .{ .mark = mark };
}

fn parseAcceptAction(accept_val: std.json.Value, action_path: []const u8) !void {
    if (accept_val == .object) {
        if (accept_val.object.count() != 0) {
            var pbuf: [common.MAX_PATH_BUF]u8 = undefined;
            common.reportLoadError(SCOPE, common.formatPath(&pbuf, action_path, "accept", .{}), "accept 对象必须为空对象 {{}}", .{});
            return error.InvalidAcceptActionFormat;
        }
    } else {
        var pbuf: [common.MAX_PATH_BUF]u8 = undefined;
        common.reportLoadError(SCOPE, common.formatPath(&pbuf, action_path, "accept", .{}), "accept 必须是空对象 {{}}", .{});
        return error.InvalidAcceptActionFormat;
    }
}
