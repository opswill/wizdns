// Business constraint validation for parsed configuration objects.

const std = @import("std");
const types = @import("types.zig");
const common = @import("diagnostics.zig");
const validator_listener = @import("validator_listener.zig");
const validator_resources = @import("validator_resources.zig");
const validator_rules = @import("validator_rules.zig");
const validator_upstreams = @import("validator_upstreams.zig");

const SCOPE = "config.validator";

fn reportError(path: []const u8, comptime fmt: []const u8, args: anytype) void {
    common.reportLoadError(SCOPE, path, fmt, args);
}

pub fn validate(cfg: *const types.Config, allocator: std.mem.Allocator) !void {
    if (cfg.listeners.len == 0) {
        reportError("listeners", "必须至少配置一个 listener", .{});
        return error.EmptyListeners;
    }
    if (cfg.upstreams.len == 0) {
        reportError("upstreams", "必须至少配置一个 upstream", .{});
        return error.EmptyUpstreams;
    }

    var listener_name_set = std.StringHashMap(void).init(allocator);
    defer listener_name_set.deinit();

    var upstream_name_set = std.StringHashMap(void).init(allocator);
    defer upstream_name_set.deinit();

    var rule_name_set = std.StringHashMap(void).init(allocator);
    defer rule_name_set.deinit();

    var resource_format_map = std.StringHashMap(types.ResourceFormat).init(allocator);
    defer resource_format_map.deinit();

    var continue_mark_set = std.StringHashMap(void).init(allocator);
    defer continue_mark_set.deinit();

    try validator_listener.validateGlobalConfig(cfg);
    try validatePacketCacheRules(cfg);
    try validator_listener.validateListeners(cfg, allocator, &listener_name_set);
    try validator_resources.validateResources(cfg, &resource_format_map);
    try validator_upstreams.validateUpstreams(cfg, allocator, &upstream_name_set);
    try validateRules(cfg, &rule_name_set, &resource_format_map, &listener_name_set, &upstream_name_set, &continue_mark_set);
}

fn validatePacketCacheRules(cfg: *const types.Config) !void {
    const cache = if (cfg.global) |global| global.cache else null;
    if (cache == null or cache.?.packet == null) return;
    for (cfg.rules, 0..) |rule, rule_idx| {
        const requests = rule.request orelse continue;
        for (requests, 0..) |request, request_idx| {
            if (!types.containsTimeRange(request.match)) continue;
            var path_buf: [common.MAX_PATH_BUF]u8 = undefined;
            const path = std.mem.print(&path_buf, "rules[{d}].request[{d}].match.time_range", .{ rule_idx, request_idx }) catch "rules";
            reportError(path, "global.cache.packet 不能与 request time_range 同时配置", .{});
            return error.PacketCacheTimeRangeConflict;
        }
    }
}

fn validateRules(
    cfg: *const types.Config,
    rule_name_set: *std.StringHashMap(void),
    resource_format_map: *const std.StringHashMap(types.ResourceFormat),
    listener_name_set: *const std.StringHashMap(void),
    upstream_name_set: *const std.StringHashMap(void),
    continue_mark_set: *std.StringHashMap(void),
) !void {
    for (cfg.rules, 0..) |rule, i| {
        var pbuf: [common.MAX_PATH_BUF]u8 = undefined;
        const rule_path = std.mem.print(&pbuf, "rules[{d}]", .{i}) catch "rules";

        if (rule.name.len == 0) {
            var pbuf2: [common.MAX_PATH_BUF]u8 = undefined;
            const p = common.formatPath(&pbuf2, rule_path, "name", .{});
            reportError(p, "rule 名称不能为空", .{});
            return error.EmptyRuleName;
        }
        if (rule_name_set.contains(rule.name)) {
            var pbuf2: [common.MAX_PATH_BUF]u8 = undefined;
            const p = common.formatPath(&pbuf2, rule_path, "name", .{});
            reportError(p, "重复的 rule 名称: {s}", .{rule.name});
            return error.DuplicateRuleName;
        }
        try rule_name_set.put(rule.name, {});

        const has_request = rule.request != null;
        const has_response = rule.response != null;
        if (!has_request and !has_response) {
            reportError(rule_path, "rule '{s}' 必须包含 request 或 response", .{rule.name});
            return error.EmptyRule;
        }
        if (!has_request and has_response) {
            reportError(rule_path, "rule '{s}' 的 response 不能单独存在，必须与 request 成对出现", .{rule.name});
            return error.ResponseRequiresRequest;
        }

        if (rule.request) |req_list| {
            if (req_list.len == 0) {
                var path_buf: [common.MAX_PATH_BUF]u8 = undefined;
                reportError(common.formatPath(&path_buf, rule_path, "request", .{}), "request 必须包含至少一个规则步骤", .{});
                return error.EmptyRulePhase;
            }
            for (req_list, 0..) |req, j| {
                try validator_rules.validateRequestMatchResources(req.match, resource_format_map, listener_name_set, rule_path, rule.name, 0);

                var pbuf2: [common.MAX_PATH_BUF]u8 = undefined;
                var pbuf3: [common.MAX_PATH_BUF]u8 = undefined;
                const base = common.formatPath(&pbuf2, rule_path, "request", .{});
                const actions_path = common.formatIndexPath(&pbuf3, base, "[{d}].actions", .{j});
                try validator_rules.validateActionList(req.actions, rule.name, actions_path, "request", j, true, upstream_name_set, resource_format_map, continue_mark_set);
            }
        }

        if (rule.response) |resp_list| {
            if (resp_list.len == 0) {
                var path_buf: [common.MAX_PATH_BUF]u8 = undefined;
                reportError(common.formatPath(&path_buf, rule_path, "response", .{}), "response 必须包含至少一个规则步骤", .{});
                return error.EmptyRulePhase;
            }
            for (resp_list, 0..) |resp, j| {
                try validator_rules.validateResponseMatchResources(resp.match, resource_format_map, rule_path, rule.name, j, 0);

                var pbuf2: [common.MAX_PATH_BUF]u8 = undefined;
                var pbuf3: [common.MAX_PATH_BUF]u8 = undefined;
                const base = common.formatPath(&pbuf2, rule_path, "response", .{});
                const actions_path = common.formatIndexPath(&pbuf3, base, "[{d}].actions", .{j});
                try validator_rules.validateActionList(resp.actions, rule.name, actions_path, "response", j, false, upstream_name_set, resource_format_map, continue_mark_set);
            }
        }
    }
}
