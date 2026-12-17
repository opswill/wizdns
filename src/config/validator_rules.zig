// Rule, matcher, and action validation helpers for config validator.

const std = @import("std");
const types = @import("types.zig");
const platform = @import("../platform/mod.zig");
const dns_resolve = platform.compat.dns_resolve;
const compat_socket = platform.compat.socket;
const regex_bindings = platform.bindings.regex;
const rr_types = @import("../wire/dns/rr_types.zig");
const rcode = @import("../wire/dns/rcode.zig");
const IpPrefix = @import("../wire/ip_prefix.zig").IpPrefix;
const common = @import("diagnostics.zig");

const SCOPE = "config.validator";

fn reportError(path: []const u8, comptime fmt: []const u8, args: anytype) void {
    common.reportLoadError(SCOPE, path, fmt, args);
}

fn validateQueryTypes(rule_path: []const u8, matcher_label: []const u8, values: []const []const u8, rule_name: []const u8) !void {
    if (values.len == 0) {
        reportError(rule_path, "rule '{s}' 的 {s} 不能为空", .{ rule_name, matcher_label });
        return error.InvalidQueryType;
    }
    for (values) |value| {
        if (rr_types.queryTypeCodeFromString(value) != null) continue;
        reportError(rule_path, "rule '{s}' 的 {s} 包含非法 DNS 类型: {s}", .{ rule_name, matcher_label, value });
        return error.InvalidQueryType;
    }
}

fn isValidRcode(value: []const u8) bool {
    return std.ascii.eqlIgnoreCase(std.mem.trim(u8, value, " \t\r\n"), "NODATA") or rcode.parseBaseCode(value) != null;
}

fn validateRcodes(rule_path: []const u8, matcher_label: []const u8, values: []const []const u8, rule_name: []const u8, allow_nodata: bool) !void {
    if (values.len == 0) {
        reportError(rule_path, "rule '{s}' 的 {s} 不能为空", .{ rule_name, matcher_label });
        return error.InvalidRcode;
    }
    for (values) |value| {
        if (!allow_nodata and std.ascii.eqlIgnoreCase(std.mem.trim(u8, value, " \t\r\n"), "NODATA")) {
            reportError(rule_path, "rule '{s}' 的 {s} 不能使用仅属于响应语义的 NODATA", .{ rule_name, matcher_label });
            return error.InvalidRcode;
        }
        if (isValidRcode(value)) continue;
        reportError(rule_path, "rule '{s}' 的 {s} 包含非法 RCODE: {s}", .{ rule_name, matcher_label, value });
        return error.InvalidRcode;
    }
}

fn validateDomainRegexList(rule_path: []const u8, rule_name: []const u8, patterns_opt: ?[]const []const u8) !void {
    const patterns = patterns_opt orelse return;
    for (patterns) |pattern| {
        var diag: regex_bindings.CompileDiagnostic = .{};
        const code = regex_bindings.compileDomainCode(pattern, &diag) catch {
            reportError(rule_path, "rule '{s}' 包含非法域名正则: {s} (code={d}, offset={d})", .{ rule_name, pattern, diag.code, diag.offset });
            return error.InvalidRegex;
        };
        regex_bindings.pcre2_code_free_8(code);
    }
}

fn validateTextRegexList(rule_path: []const u8, rule_name: []const u8, patterns_opt: ?[]const []const u8) !void {
    const patterns = patterns_opt orelse return;
    for (patterns) |pattern| {
        var diag: regex_bindings.CompileDiagnostic = .{};
        const code = regex_bindings.compileCode(pattern, &diag) catch {
            reportError(rule_path, "rule '{s}' 包含非法文本正则: {s} (code={d}, offset={d})", .{ rule_name, pattern, diag.code, diag.offset });
            return error.InvalidRegex;
        };
        regex_bindings.pcre2_code_free_8(code);
    }
}

fn validateDomainResourceRefs(
    resource_names_opt: ?[]const []const u8,
    resource_format_map: *const std.StringHashMap(types.ResourceFormat),
    rule_path: []const u8,
    rule_name: []const u8,
    comptime label: []const u8,
) !void {
    const resource_names = resource_names_opt orelse return;
    for (resource_names) |res_name| {
        const fmt = resource_format_map.get(res_name) orelse {
            reportError(rule_path, "rule '{s}' " ++ label ++ " 引用了不存在的 resource: {s}", .{ rule_name, res_name });
            return error.InvalidResourceReference;
        };
        if (fmt == .addr_list) {
            reportError(rule_path, "rule '{s}' " ++ label ++ " 不能引用 addr_list 格式的 resource: {s}", .{ rule_name, res_name });
            return error.IncompatibleResourceFormat;
        }
    }
}

fn validateAddrResourceRefs(
    resource_names_opt: ?[]const []const u8,
    resource_format_map: *const std.StringHashMap(types.ResourceFormat),
    rule_path: []const u8,
    rule_name: []const u8,
    comptime label: []const u8,
) !void {
    const resource_names = resource_names_opt orelse return;
    for (resource_names) |res_name| {
        const fmt = resource_format_map.get(res_name) orelse {
            reportError(rule_path, "rule '{s}' " ++ label ++ " 引用了不存在的 resource: {s}", .{ rule_name, res_name });
            return error.InvalidResourceReference;
        };
        if (fmt != .addr_list and fmt != .sing_box) {
            reportError(rule_path, "rule '{s}' " ++ label ++ " 仅支持 addr_list/sing_box 格式的 resource: {s} (format={s})", .{ rule_name, res_name, @tagName(fmt) });
            return error.IncompatibleResourceFormat;
        }
    }
}

fn validateRdataModify(actions_path: []const u8, action_index: usize, rdata: types.RdataModify) !void {
    const addrs = rdata.addr orelse return;
    if (addrs.len == 0) {
        reportError(actions_path, "modify.set.rdata.addr 不能为空数组", .{});
        return error.InvalidRdataModify;
    }

    var has_ipv4 = false;
    var has_ipv6 = false;
    for (addrs) |addr_text| {
        const addr = dns_resolve.parseIpLiteral(addr_text, 0) catch {
            reportError(actions_path, "actions[{d}].modify.set.rdata.addr 包含非法 IP: {s}", .{ action_index, addr_text });
            return error.InvalidIpAddress;
        };
        const seen = switch (addr.family()) {
            compat_socket.AF.INET => &has_ipv4,
            compat_socket.AF.INET6 => &has_ipv6,
            else => return error.InvalidIpAddress,
        };
        if (seen.*) {
            reportError(actions_path, "actions[{d}].modify.set.rdata.addr 每个地址族最多配置一个地址", .{action_index});
            return error.DuplicateRdataAddressFamily;
        }
        seen.* = true;
    }
}

/// Validates a request or response action list.
pub fn validateActionList(
    actions: []const types.Action,
    rule_name: []const u8,
    actions_path: []const u8,
    comptime phase_name: []const u8,
    step_index: usize,
    comptime is_request: bool,
    name_set: *const std.StringHashMap(void),
    resource_format_map: *const std.StringHashMap(types.ResourceFormat),
    continue_mark_set: *std.StringHashMap(void),
) !void {
    if (actions.len == 0) {
        reportError(actions_path, "rule '{s}' 的 " ++ phase_name ++ "[{d}].actions 不能为空", .{ rule_name, step_index });
        return error.NoActions;
    }

    const last_action = actions[actions.len - 1];
    const last_is_continue = switch (last_action) {
        .@"continue" => true,
        else => false,
    };
    if (!last_action.isTerminating() and !last_is_continue) {
        reportError(actions_path, "rule '{s}' 的 " ++ phase_name ++ "[{d}] 最后一个 action 必须是终止 action 或 continue", .{ rule_name, step_index });
        return error.LastActionMustBeTerminating;
    }

    for (actions, 0..) |act, ai| {
        const phase_valid = if (is_request) act.isValidInRequest() else act.isValidInResponse();
        if (!phase_valid) {
            var pbuf: [common.MAX_PATH_BUF]u8 = undefined;
            const p = common.formatIndexPath(&pbuf, actions_path, "[{d}]", .{ai});
            reportError(p, "rule '{s}' 的 " ++ phase_name ++ "[{d}] action 在 " ++ phase_name ++ " 阶段无效: {s}", .{ rule_name, step_index, @tagName(act) });
            return error.InvalidActionForPhase;
        }

        const act_is_continue = switch (act) {
            .@"continue" => true,
            else => false,
        };
        if (act_is_continue and ai != actions.len - 1) {
            var pbuf: [common.MAX_PATH_BUF]u8 = undefined;
            const p = common.formatIndexPath(&pbuf, actions_path, "[{d}]", .{ai});
            reportError(p, "rule '{s}' 的 " ++ phase_name ++ "[{d}] continue 必须是最后一个 action", .{ rule_name, step_index });
            return error.InvalidContinueActionOrder;
        }

        if (act.isTerminating() and ai != actions.len - 1) {
            var pbuf: [common.MAX_PATH_BUF]u8 = undefined;
            const p = common.formatIndexPath(&pbuf, actions_path, "[{d}]", .{ai});
            reportError(p, "rule '{s}' 的 " ++ phase_name ++ "[{d}] 终止 action 必须是最后一个 action: {s}", .{ rule_name, step_index, @tagName(act) });
            return error.InvalidTerminatingActionOrder;
        }

        switch (act) {
            .reject => |reject| {
                if (reject.rcode) |value| {
                    if (!isValidRcode(value)) {
                        reportError(actions_path, "actions[{d}].reject.rcode 非法: {s}", .{ ai, value });
                        return error.InvalidRcode;
                    }
                }
            },
            .reply => |reply| {
                if (!isValidRcode(reply.rcode)) {
                    reportError(actions_path, "actions[{d}].reply.rcode 非法: {s}", .{ ai, reply.rcode });
                    return error.InvalidRcode;
                }
            },
            .modify => |modify| {
                if (modify.set) |set| {
                    if (set.edns) |edns| {
                        if (edns.ecs) |ecs| {
                            _ = IpPrefix.parse(ecs) catch {
                                reportError(actions_path, "actions[{d}].modify.set.edns.ecs 包含非法 CIDR: {s}", .{ ai, ecs });
                                return error.InvalidEcsModify;
                            };
                        }
                    }
                    if (set.rdata) |rdata| try validateRdataModify(actions_path, ai, rdata);
                }
            },
            .@"continue" => |cont| {
                if (cont.mark) |m| {
                    if (m.len == 0) {
                        var pbuf: [common.MAX_PATH_BUF]u8 = undefined;
                        const p = common.formatIndexPath(&pbuf, actions_path, "[{d}]", .{ai});
                        reportError(p, "continue.mark 不能为空字符串", .{});
                        return error.EmptyContinueMark;
                    }
                    if (continue_mark_set.contains(m)) {
                        var pbuf: [common.MAX_PATH_BUF]u8 = undefined;
                        const p = common.formatIndexPath(&pbuf, actions_path, "[{d}]", .{ai});
                        reportError(p, "continue.mark 全局唯一冲突: {s}", .{m});
                        return error.DuplicateContinueMark;
                    }
                    try continue_mark_set.put(m, {});
                }
            },
            else => {},
        }

        if (is_request and act == .forward) {
            if (!name_set.contains(act.forward.upstream)) {
                var pbuf: [common.MAX_PATH_BUF]u8 = undefined;
                var pbuf2: [common.MAX_PATH_BUF]u8 = undefined;
                const step = common.formatIndexPath(&pbuf, actions_path, "[{d}]", .{ai});
                const apath = common.formatPath(&pbuf2, step, "forward.upstream", .{});
                reportError(apath, "rule '{s}' forward 引用了不存在的上游: {s}", .{ rule_name, act.forward.upstream });
                return error.InvalidReference;
            }
        }

        if (act == .reply) {
            if (act.reply.resource) |res_name| {
                var pbuf: [common.MAX_PATH_BUF]u8 = undefined;
                var pbuf2: [common.MAX_PATH_BUF]u8 = undefined;
                const step = common.formatIndexPath(&pbuf, actions_path, "[{d}]", .{ai});
                const apath = common.formatPath(&pbuf2, step, "reply.resource", .{});
                const prefix = if (is_request) "" else phase_name ++ " ";
                const fmt = resource_format_map.get(res_name) orelse {
                    reportError(apath, "rule '{s}' " ++ prefix ++ "reply 引用了不存在的 resource: {s}", .{ rule_name, res_name });
                    return error.InvalidResourceReference;
                };
                if (fmt != .hosts and fmt != .zone_file) {
                    reportError(apath, "rule '{s}' " ++ prefix ++ "reply.resource 仅支持 hosts/zone_file 格式: {s} (format={s})", .{ rule_name, res_name, @tagName(fmt) });
                    return error.IncompatibleResourceFormat;
                }
            }
        }
    }
}

/// Validates RequestMatch references, resource formats, and regex syntax.
pub fn validateRequestMatchResources(
    match: types.RequestMatch,
    resource_format_map: *const std.StringHashMap(types.ResourceFormat),
    listener_set: *const std.StringHashMap(void),
    rule_path: []const u8,
    rule_name: []const u8,
    depth: u8,
) !void {
    if (depth >= types.MAX_MATCH_DEPTH) {
        reportError(rule_path, "rule '{s}' request.match 嵌套层数超过上限（最大 {d} 层）", .{ rule_name, types.MAX_MATCH_DEPTH });
        return error.NestingTooDeep;
    }

    switch (match) {
        .@"and" => |matches| {
            for (matches) |m| {
                try validateRequestMatchResources(m, resource_format_map, listener_set, rule_path, rule_name, depth + 1);
            }
        },
        .@"or" => |matches| {
            for (matches) |m| {
                try validateRequestMatchResources(m, resource_format_map, listener_set, rule_path, rule_name, depth + 1);
            }
        },
        .not => |m| {
            try validateRequestMatchResources(m.*, resource_format_map, listener_set, rule_path, rule_name, depth + 1);
        },
        .qname => |matcher| {
            try validateDomainResourceRefs(matcher.resource, resource_format_map, rule_path, rule_name, "qname");
            try validateDomainRegexList(rule_path, rule_name, matcher.regex);
        },
        .source_addr => |matcher| {
            try validateAddrResourceRefs(matcher.resource, resource_format_map, rule_path, rule_name, "source_addr");
        },
        .listener => |listener_names| {
            for (listener_names) |listener_name| {
                if (!listener_set.contains(listener_name)) {
                    reportError(rule_path, "rule '{s}' listener 引用了不存在的 listener: {s}", .{ rule_name, listener_name });
                    return error.InvalidListenerReference;
                }
            }
        },
        .mark => |mark_val| {
            if (mark_val.len == 0) {
                reportError(rule_path, "rule '{s}' request.match.mark 不能为空字符串", .{rule_name});
                return error.EmptyMark;
            }
        },
        .qtype => |qtypes| try validateQueryTypes(rule_path, "request.qtype", qtypes, rule_name),
        .rcode => |values| try validateRcodes(rule_path, "request.rcode", values, rule_name, false),
        .flags,
        .exists,
        .edns,
        .time_range,
        => {},
    }
}

/// Validates ResponseMatch references, resource formats, and regex syntax.
pub fn validateResponseMatchResources(
    match: types.ResponseMatch,
    resource_format_map: *const std.StringHashMap(types.ResourceFormat),
    rule_path: []const u8,
    rule_name: []const u8,
    response_index: usize,
    depth: u8,
) !void {
    if (depth >= types.MAX_MATCH_DEPTH) {
        reportError(rule_path, "rule '{s}' response[{d}].match 嵌套层数超过上限（最大 {d} 层）", .{ rule_name, response_index, types.MAX_MATCH_DEPTH });
        return error.NestingTooDeep;
    }

    switch (match) {
        .@"and" => |matches| {
            for (matches) |m| {
                try validateResponseMatchResources(m, resource_format_map, rule_path, rule_name, response_index, depth + 1);
            }
        },
        .@"or" => |matches| {
            for (matches) |m| {
                try validateResponseMatchResources(m, resource_format_map, rule_path, rule_name, response_index, depth + 1);
            }
        },
        .not => |m| {
            try validateResponseMatchResources(m.*, resource_format_map, rule_path, rule_name, response_index, depth + 1);
        },
        .answer, .authority, .additional => |rr_match| {
            if (rr_match.type) |type_names| {
                try validateQueryTypes(rule_path, "response RR type", type_names, rule_name);
            }
            if (rr_match.name) |domain_matcher| {
                try validateDomainResourceRefs(domain_matcher.resource, resource_format_map, rule_path, rule_name, "response rr.name");
                try validateDomainRegexList(rule_path, rule_name, domain_matcher.regex);
            }
            if (rr_match.rdata) |rdata_matcher| {
                if (rdata_matcher.addr) |addr_matcher| {
                    try validateAddrResourceRefs(addr_matcher.resource, resource_format_map, rule_path, rule_name, "response rdata.addr");
                }
                if (rdata_matcher.domain) |domain_matcher| {
                    try validateDomainResourceRefs(domain_matcher.resource, resource_format_map, rule_path, rule_name, "response rdata.domain");
                    try validateDomainRegexList(rule_path, rule_name, domain_matcher.regex);
                }
                if (rdata_matcher.text) |text_matcher| {
                    try validateTextRegexList(rule_path, rule_name, text_matcher.regex);
                }
            }
        },
        .rcode => |values| try validateRcodes(rule_path, "response.rcode", values, rule_name, true),
        .flags,
        .exists,
        => {},
    }
}
