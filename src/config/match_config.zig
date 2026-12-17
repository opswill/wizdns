// config/match_config.zig - request and response match config parsing

const std = @import("std");
const types = @import("types.zig");
const common = @import("diagnostics.zig");
const edns_config = @import("edns_config.zig");
const exists_config = @import("exists_config.zig");
const match_primitives = @import("match_primitives.zig");
const time_config = @import("time_config.zig");

const SCOPE = "config.parser";

const parseAddrMatcher = match_primitives.parseAddrMatcher;
const parseDomainMatcher = match_primitives.parseDomainMatcher;
const parseRequestFlags = match_primitives.parseRequestFlags;
const parseResponseFlags = match_primitives.parseResponseFlags;
const parseRRMatch = match_primitives.parseRRMatch;
const freeRequestMatch = match_primitives.freeRequestMatch;
const freeResponseMatch = match_primitives.freeResponseMatch;

/// 解析 RequestMatch 条件（递归）
pub fn parseRequestMatch(val: std.json.Value, allocator: std.mem.Allocator, path: []const u8) !types.RequestMatch {
    return parseRequestMatchWithDepth(val, allocator, path, 0);
}

fn parseRequestMatchWithDepth(val: std.json.Value, allocator: std.mem.Allocator, path: []const u8, depth: u8) anyerror!types.RequestMatch {
    if (depth >= types.MAX_MATCH_DEPTH) {
        common.reportLoadError(SCOPE, path, "match 嵌套层数超过上限（最大 {d} 层）", .{types.MAX_MATCH_DEPTH});
        return error.NestingTooDeep;
    }

    const obj = switch (val) {
        .object => |o| o,
        else => {
            common.reportLoadError(SCOPE, path, "match 必须是对象", .{});
            return error.InvalidMatchFormat;
        },
    };
    _ = try common.requireExactlyOneKnownField(
        SCOPE,
        obj,
        path,
        .{ "and", "or", "not", "rcode", "flags", "listener", "mark", "qname", "qtype", "source_addr", "exists", "edns", "time_range" },
        "RequestMatch",
        error.UnknownRequestMatchType,
        error.AmbiguousMatchFormat,
    );

    if (obj.get("and")) |and_val| {
        return types.RequestMatch{ .@"and" = try parseLogicalArray(types.RequestMatch, and_val, allocator, path, "and", depth) };
    }

    if (obj.get("or")) |or_val| {
        return types.RequestMatch{ .@"or" = try parseLogicalArray(types.RequestMatch, or_val, allocator, path, "or", depth) };
    }

    if (obj.get("not")) |not_val| {
        const condition = try allocator.create(types.RequestMatch);
        errdefer allocator.destroy(condition);
        var pbuf: [common.MAX_PATH_BUF]u8 = undefined;
        const not_path = common.formatPath(&pbuf, path, "not", .{});
        condition.* = try parseRequestMatchWithDepth(not_val, allocator, not_path, depth + 1);
        return types.RequestMatch{ .not = condition };
    }

    if (obj.get("rcode")) |rcode_val| {
        var pbuf: [common.MAX_PATH_BUF]u8 = undefined;
        const p = common.formatPath(&pbuf, path, "rcode", .{});
        return types.RequestMatch{ .rcode = try common.parseStringArray(SCOPE, rcode_val, allocator, p) };
    }

    if (obj.get("flags")) |flags_val| {
        var pbuf: [common.MAX_PATH_BUF]u8 = undefined;
        const p = common.formatPath(&pbuf, path, "flags", .{});
        return types.RequestMatch{ .flags = try parseRequestFlags(flags_val, p) };
    }

    if (obj.get("listener")) |listener_val| {
        var pbuf: [common.MAX_PATH_BUF]u8 = undefined;
        const p = common.formatPath(&pbuf, path, "listener", .{});
        return types.RequestMatch{ .listener = try common.parseStringArray(SCOPE, listener_val, allocator, p) };
    }

    if (obj.get("mark")) |mark_val| {
        var pbuf: [common.MAX_PATH_BUF]u8 = undefined;
        const p = common.formatPath(&pbuf, path, "mark", .{});
        if (mark_val != .string) {
            common.reportLoadError(SCOPE, p, "必须是字符串", .{});
            return error.ExpectedString;
        }
        return types.RequestMatch{ .mark = mark_val.string };
    }

    if (obj.get("qname")) |qname_val| {
        var pbuf: [common.MAX_PATH_BUF]u8 = undefined;
        const p = common.formatPath(&pbuf, path, "qname", .{});
        return types.RequestMatch{ .qname = try parseDomainMatcher(qname_val, allocator, p) };
    }

    if (obj.get("qtype")) |qtype_val| {
        var pbuf: [common.MAX_PATH_BUF]u8 = undefined;
        const p = common.formatPath(&pbuf, path, "qtype", .{});
        return types.RequestMatch{ .qtype = try common.parseStringArray(SCOPE, qtype_val, allocator, p) };
    }

    if (obj.get("source_addr")) |src_val| {
        var pbuf: [common.MAX_PATH_BUF]u8 = undefined;
        const p = common.formatPath(&pbuf, path, "source_addr", .{});
        return types.RequestMatch{ .source_addr = try parseAddrMatcher(src_val, allocator, p) };
    }

    if (obj.get("exists")) |exists_val| {
        var pbuf: [common.MAX_PATH_BUF]u8 = undefined;
        const p = common.formatPath(&pbuf, path, "exists", .{});
        return types.RequestMatch{ .exists = try exists_config.parseRequestExistsMatch(exists_val, p) };
    }

    if (obj.get("edns")) |edns_val| {
        var pbuf: [common.MAX_PATH_BUF]u8 = undefined;
        const p = common.formatPath(&pbuf, path, "edns", .{});
        return types.RequestMatch{ .edns = try edns_config.parseEdnsMatch(edns_val, p) };
    }

    if (obj.get("time_range")) |tr_val| {
        var pbuf: [common.MAX_PATH_BUF]u8 = undefined;
        const p = common.formatPath(&pbuf, path, "time_range", .{});
        return types.RequestMatch{ .time_range = try time_config.parseTimeRanges(tr_val, allocator, p) };
    }

    common.reportLoadError(SCOPE, path, "未知的 RequestMatch 类型（必须包含 and/or/not/rcode/flags/listener/mark/qname/qtype/source_addr/exists/edns/time_range 之一）", .{});
    return error.UnknownRequestMatchType;
}

fn parseLogicalArray(comptime MatchType: type, val: std.json.Value, allocator: std.mem.Allocator, path: []const u8, comptime field: []const u8, depth: u8) anyerror![]const MatchType {
    if (val != .array) {
        var pbuf: [common.MAX_PATH_BUF]u8 = undefined;
        common.reportLoadError(SCOPE, common.formatPath(&pbuf, path, field, .{}), "必须是数组", .{});
        return error.InvalidMatchFormat;
    }
    const array = val.array;
    if (array.items.len == 0) {
        var pbuf: [common.MAX_PATH_BUF]u8 = undefined;
        common.reportLoadError(SCOPE, common.formatPath(&pbuf, path, field, .{}), "不能为空数组", .{});
        return error.EmptyLogicalMatch;
    }

    const free_fn = if (MatchType == types.RequestMatch) freeRequestMatch else freeResponseMatch;
    const parse_fn = if (MatchType == types.RequestMatch) parseRequestMatchWithDepth else parseResponseMatchWithDepth;

    var conditions = try allocator.alloc(MatchType, array.items.len);
    var parsed_count: usize = 0;
    errdefer {
        for (conditions[0..parsed_count]) |condition| {
            free_fn(allocator, &condition);
        }
        allocator.free(conditions);
    }
    for (array.items, 0..) |item, i| {
        var pbuf: [common.MAX_PATH_BUF]u8 = undefined;
        const item_path = common.formatIndexPath(&pbuf, path, "." ++ field ++ "[{d}]", .{i});
        conditions[i] = try parse_fn(item, allocator, item_path, depth + 1);
        parsed_count = i + 1;
    }
    return conditions;
}

/// Parses ResponseMatch recursively.
pub fn parseResponseMatch(val: std.json.Value, allocator: std.mem.Allocator, path: []const u8) !types.ResponseMatch {
    return parseResponseMatchWithDepth(val, allocator, path, 0);
}

fn parseResponseMatchWithDepth(val: std.json.Value, allocator: std.mem.Allocator, path: []const u8, depth: u8) anyerror!types.ResponseMatch {
    if (depth >= types.MAX_MATCH_DEPTH) {
        common.reportLoadError(SCOPE, path, "match 嵌套层数超过上限（最大 {d} 层）", .{types.MAX_MATCH_DEPTH});
        return error.NestingTooDeep;
    }

    const obj = switch (val) {
        .object => |o| o,
        else => {
            common.reportLoadError(SCOPE, path, "match 必须是对象", .{});
            return error.InvalidMatchFormat;
        },
    };
    _ = try common.requireExactlyOneKnownField(
        SCOPE,
        obj,
        path,
        .{ "and", "or", "not", "rcode", "flags", "exists", "answer", "authority", "additional" },
        "ResponseMatch",
        error.UnknownResponseMatchType,
        error.AmbiguousMatchFormat,
    );

    if (obj.get("and")) |and_val| {
        return types.ResponseMatch{ .@"and" = try parseLogicalArray(types.ResponseMatch, and_val, allocator, path, "and", depth) };
    }

    if (obj.get("or")) |or_val| {
        return types.ResponseMatch{ .@"or" = try parseLogicalArray(types.ResponseMatch, or_val, allocator, path, "or", depth) };
    }

    if (obj.get("not")) |not_val| {
        const condition = try allocator.create(types.ResponseMatch);
        errdefer allocator.destroy(condition);
        var pbuf: [common.MAX_PATH_BUF]u8 = undefined;
        const not_path = common.formatPath(&pbuf, path, "not", .{});
        condition.* = try parseResponseMatchWithDepth(not_val, allocator, not_path, depth + 1);
        return types.ResponseMatch{ .not = condition };
    }

    if (obj.get("rcode")) |rcode_val| {
        var pbuf: [common.MAX_PATH_BUF]u8 = undefined;
        const p = common.formatPath(&pbuf, path, "rcode", .{});
        return types.ResponseMatch{ .rcode = try common.parseStringArray(SCOPE, rcode_val, allocator, p) };
    }

    if (obj.get("flags")) |flags_val| {
        var pbuf: [common.MAX_PATH_BUF]u8 = undefined;
        const p = common.formatPath(&pbuf, path, "flags", .{});
        return types.ResponseMatch{ .flags = try parseResponseFlags(flags_val, p) };
    }

    if (obj.get("exists")) |exists_val| {
        var pbuf: [common.MAX_PATH_BUF]u8 = undefined;
        const p = common.formatPath(&pbuf, path, "exists", .{});
        return types.ResponseMatch{ .exists = try exists_config.parseResponseExistsMatch(exists_val, p) };
    }

    if (obj.get("answer")) |answer_val| {
        var pbuf: [common.MAX_PATH_BUF]u8 = undefined;
        const p = common.formatPath(&pbuf, path, "answer", .{});
        return types.ResponseMatch{ .answer = try parseRRMatch(answer_val, allocator, p) };
    }

    if (obj.get("authority")) |authority_val| {
        var pbuf: [common.MAX_PATH_BUF]u8 = undefined;
        const p = common.formatPath(&pbuf, path, "authority", .{});
        return types.ResponseMatch{ .authority = try parseRRMatch(authority_val, allocator, p) };
    }

    if (obj.get("additional")) |additional_val| {
        var pbuf: [common.MAX_PATH_BUF]u8 = undefined;
        const p = common.formatPath(&pbuf, path, "additional", .{});
        return types.ResponseMatch{ .additional = try parseRRMatch(additional_val, allocator, p) };
    }

    common.reportLoadError(SCOPE, path, "未知的 ResponseMatch 类型（必须包含 and/or/not/rcode/flags/exists/answer/authority/additional 之一）", .{});
    return error.UnknownResponseMatchType;
}
