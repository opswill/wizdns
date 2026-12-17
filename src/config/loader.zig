// JSON configuration loader, typed conversion, and arena compaction.

const std = @import("std");
const types = @import("types.zig");
const common = @import("diagnostics.zig");
const loader_json = @import("loader_json.zig");
const loader_resources = @import("loader_resources.zig");
const parser = @import("parser.zig");
const platform = @import("../platform/mod.zig");
const response_record = @import("../wire/dns/response_record.zig");

const SCOPE = "config.loader";
const UpstreamServer = @FieldType(types.Upstream, "server");
const UpstreamGroup = @FieldType(types.Upstream, "group");
const MAX_CONFIG_FILE_BYTES: usize = 10 * 1024 * 1024;

pub fn load(io: std.Io, allocator: std.mem.Allocator, path: []const u8) !std.json.Parsed(types.Config) {
    common.reportLoadInfo(SCOPE, "开始加载配置文件: {s}", .{path});
    const content = platform.compat.fs.readFileAlloc(io, allocator, path, MAX_CONFIG_FILE_BYTES) catch |err| {
        common.reportLoadError(SCOPE, "", "无法读取配置文件 ({s}): {s}", .{ path, @errorName(err) });
        return err;
    };
    defer allocator.free(content);

    // Free the temporary JSON Value AST before returning so only compact owned config remains resident.
    var tree = try loader_json.parseValueTree(allocator, path, content);
    defer tree.deinit();

    const out_arena = try allocator.create(std.heap.ArenaAllocator);
    out_arena.* = std.heap.ArenaAllocator.init(allocator);
    errdefer {
        out_arena.deinit();
        allocator.destroy(out_arena);
    }
    const arena_allocator = out_arena.allocator();

    const root = switch (tree.value) {
        .object => |obj| obj,
        else => {
            common.reportLoadError(SCOPE, "", "配置文件根节点必须是 JSON 对象", .{});
            return error.InvalidConfigRoot;
        },
    };
    var config: types.Config = .{ .listeners = &.{}, .upstreams = &.{} };

    try common.requireKnownFields(types.Config, SCOPE, root, "");

    if (root.get("global")) |g| {
        if (g != .null) {
            config.global = std.json.parseFromValueLeaky(types.Global, arena_allocator, g, .{ .allocate = .alloc_always }) catch |err| {
                common.reportLoadError(SCOPE, "global", "配置解析失败: {any}", .{err});
                return err;
            };
        }
    }

    if (root.get("listeners")) |l| {
        if (l != .array) {
            common.reportLoadError(SCOPE, "listeners", "listeners 必须是数组", .{});
            return error.InvalidListenersType;
        }
        for (l.array.items, 0..) |li, li_idx| {
            if (li == .object) {
                var lbuf: [common.MAX_PATH_BUF]u8 = undefined;
                const li_path = std.mem.print(&lbuf, "listeners[{d}]", .{li_idx}) catch "listeners";
                try common.requireKnownFields(types.Listener, SCOPE, li.object, li_path);
            }
        }
        config.listeners = std.json.parseFromValueLeaky([]types.Listener, arena_allocator, l, .{ .allocate = .alloc_always }) catch |err| {
            common.reportLoadError(SCOPE, "listeners", "配置解析失败: {any}", .{err});
            return err;
        };
    }

    if (root.get("upstreams")) |u| {
        if (u != .array) {
            common.reportLoadError(SCOPE, "upstreams", "upstreams 必须是数组", .{});
            return error.InvalidUpstreamsType;
        }
        const u_array = u.array;
        var upstreams = try arena_allocator.alloc(types.Upstream, u_array.items.len);
        for (u_array.items, 0..) |item, i| {
            var pbuf: [common.MAX_PATH_BUF]u8 = undefined;
            const item_path = std.mem.print(&pbuf, "upstreams[{d}]", .{i}) catch "upstreams";

            const obj = switch (item) {
                .object => |o| o,
                else => {
                    common.reportLoadError(SCOPE, item_path, "upstreams 元素必须是对象", .{});
                    return error.InvalidUpstreamEntryType;
                },
            };

            const server_val_opt = obj.get("server");
            const group_val_opt = obj.get("group");
            var wrapper_it = obj.iterator();
            while (wrapper_it.next()) |entry| {
                const key = entry.key_ptr.*;
                if (!std.mem.eql(u8, key, "server") and !std.mem.eql(u8, key, "group")) {
                    common.reportLoadError(SCOPE, item_path, "upstream 不支持字段 \"{s}\"（仅允许 server/group）", .{key});
                    return error.UnknownConfigField;
                }
            }
            if (server_val_opt != null and group_val_opt != null) {
                common.reportLoadError(SCOPE, item_path, "upstream 只能包含 server 或 group 之一", .{});
                return error.InvalidUpstreamFormat;
            }

            if (server_val_opt) |server_val| {
                var pbuf2: [common.MAX_PATH_BUF]u8 = undefined;
                const server_path = common.formatPath(&pbuf2, item_path, "server", .{});

                if (server_val == .object) {
                    try common.requireKnownFields(UpstreamServer, SCOPE, server_val.object, server_path);
                }

                const server = std.json.parseFromValueLeaky(UpstreamServer, arena_allocator, server_val, .{ .allocate = .alloc_always }) catch |err| {
                    common.reportLoadError(SCOPE, server_path, "配置解析失败: {any}", .{err});
                    return err;
                };
                upstreams[i] = .{ .server = server };
            } else if (group_val_opt) |group_val| {
                var pbuf2: [common.MAX_PATH_BUF]u8 = undefined;
                const group_path = common.formatPath(&pbuf2, item_path, "group", .{});

                if (group_val == .object) {
                    try common.requireKnownFields(UpstreamGroup, SCOPE, group_val.object, group_path);
                }

                const group = std.json.parseFromValueLeaky(UpstreamGroup, arena_allocator, group_val, .{ .allocate = .alloc_always }) catch |err| {
                    common.reportLoadError(SCOPE, group_path, "配置解析失败: {any}", .{err});
                    return err;
                };
                upstreams[i] = .{ .group = group };
            } else {
                common.reportLoadError(SCOPE, item_path, "必须包含 'server' 或 'group' 字段", .{});
                return error.InvalidUpstreamFormat;
            }
        }
        config.upstreams = upstreams;
    }

    if (root.get("default_upstream")) |value| {
        config.default_upstream = try parseOptionalRootString(arena_allocator, value, "default_upstream");
    }
    if (root.get("bootstrap_upstream")) |value| {
        config.bootstrap_upstream = try parseOptionalRootString(arena_allocator, value, "bootstrap_upstream");
    }

    if (root.get("rules")) |r| {
        if (r != .null) {
            if (r != .array) {
                common.reportLoadError(SCOPE, "rules", "rules 必须是数组", .{});
                return error.InvalidRulesType;
            }
            const r_array = r.array;
            var rules = try arena_allocator.alloc(types.Rule, r_array.items.len);

            for (r_array.items, 0..) |item, i| {
                var pbuf: [common.MAX_PATH_BUF]u8 = undefined;
                const rule_path = std.mem.print(&pbuf, "rules[{d}]", .{i}) catch "rules";

                const obj = switch (item) {
                    .object => |o| o,
                    else => {
                        common.reportLoadError(SCOPE, rule_path, "rules 元素必须是对象", .{});
                        return error.InvalidRuleEntryType;
                    },
                };

                try common.requireKnownFields(types.Rule, SCOPE, obj, rule_path);

                const name_val = obj.get("name") orelse {
                    common.reportLoadError(SCOPE, rule_path, "缺少 'name' 字段", .{});
                    return error.MissingRuleName;
                };
                const name = switch (name_val) {
                    .string => |s| try arena_allocator.dupe(u8, s),
                    else => {
                        var pbuf2: [common.MAX_PATH_BUF]u8 = undefined;
                        common.reportLoadError(SCOPE, common.formatPath(&pbuf2, rule_path, "name", .{}), "必须是字符串", .{});
                        return error.InvalidRuleName;
                    },
                };

                const request: ?[]const types.RequestRule = if (obj.get("request")) |req_val| blk: {
                    if (req_val == .null) break :blk null;
                    if (req_val != .array) {
                        var pbuf2: [common.MAX_PATH_BUF]u8 = undefined;
                        const request_path = common.formatPath(&pbuf2, rule_path, "request", .{});
                        common.reportLoadError(SCOPE, request_path, "必须是数组", .{});
                        return error.InvalidRequestType;
                    }
                    const req_array = req_val.array;
                    var request_rules = try arena_allocator.alloc(types.RequestRule, req_array.items.len);

                    for (req_array.items, 0..) |req_item, j| {
                        var pbuf3: [common.MAX_PATH_BUF]u8 = undefined;
                        const req_item_path = std.mem.print(&pbuf3, "{s}.request[{d}]", .{ rule_path, j }) catch rule_path;

                        const req_obj = switch (req_item) {
                            .object => |o| o,
                            else => {
                                common.reportLoadError(SCOPE, req_item_path, "request 元素必须是对象", .{});
                                return error.InvalidRequestType;
                            },
                        };

                        try common.requireKnownFields(types.RequestRule, SCOPE, req_obj, req_item_path);

                        const match_val = req_obj.get("match") orelse {
                            var pbuf4: [common.MAX_PATH_BUF]u8 = undefined;
                            const match_path = common.formatPath(&pbuf4, req_item_path, "match", .{});
                            common.reportLoadError(SCOPE, match_path, "缺少字段", .{});
                            return error.MissingMatch;
                        };
                        var pbuf4: [common.MAX_PATH_BUF]u8 = undefined;
                        const match_path = common.formatPath(&pbuf4, req_item_path, "match", .{});
                        const match = try cloneRequestMatch(arena_allocator, try parser.parseRequestMatch(match_val, arena_allocator, match_path));

                        const actions_val = req_obj.get("actions") orelse {
                            var pbuf5: [common.MAX_PATH_BUF]u8 = undefined;
                            const actions_path = common.formatPath(&pbuf5, req_item_path, "actions", .{});
                            common.reportLoadError(SCOPE, actions_path, "缺少字段", .{});
                            return error.MissingActions;
                        };
                        var pbuf5: [common.MAX_PATH_BUF]u8 = undefined;
                        const actions_path = common.formatPath(&pbuf5, req_item_path, "actions", .{});
                        const actions = try cloneActions(arena_allocator, try parser.parseActions(actions_val, arena_allocator, actions_path));

                        request_rules[j] = types.RequestRule{
                            .match = match,
                            .actions = actions,
                        };
                    }

                    break :blk request_rules;
                } else null;

                const response: ?[]const types.ResponseRule = if (obj.get("response")) |resp_val| blk: {
                    if (resp_val == .null) break :blk null;
                    if (resp_val != .array) {
                        var pbuf2: [common.MAX_PATH_BUF]u8 = undefined;
                        const response_path = common.formatPath(&pbuf2, rule_path, "response", .{});
                        common.reportLoadError(SCOPE, response_path, "必须是数组", .{});
                        return error.InvalidResponseType;
                    }
                    const resp_array = resp_val.array;
                    var response_rules = try arena_allocator.alloc(types.ResponseRule, resp_array.items.len);

                    for (resp_array.items, 0..) |resp_item, j| {
                        var pbuf3: [common.MAX_PATH_BUF]u8 = undefined;
                        const resp_item_path = std.mem.print(&pbuf3, "{s}.response[{d}]", .{ rule_path, j }) catch rule_path;

                        const resp_obj = switch (resp_item) {
                            .object => |o| o,
                            else => {
                                common.reportLoadError(SCOPE, resp_item_path, "必须是对象", .{});
                                return error.InvalidResponseEntryType;
                            },
                        };

                        try common.requireKnownFields(types.ResponseRule, SCOPE, resp_obj, resp_item_path);

                        const match_val = resp_obj.get("match") orelse {
                            var pbuf4: [common.MAX_PATH_BUF]u8 = undefined;
                            const match_path = common.formatPath(&pbuf4, resp_item_path, "match", .{});
                            common.reportLoadError(SCOPE, match_path, "缺少字段", .{});
                            return error.MissingMatch;
                        };
                        var pbuf4: [common.MAX_PATH_BUF]u8 = undefined;
                        const match_path = common.formatPath(&pbuf4, resp_item_path, "match", .{});
                        const match = try cloneResponseMatch(arena_allocator, try parser.parseResponseMatch(match_val, arena_allocator, match_path));

                        const actions_val = resp_obj.get("actions") orelse {
                            var pbuf5: [common.MAX_PATH_BUF]u8 = undefined;
                            const actions_path = common.formatPath(&pbuf5, resp_item_path, "actions", .{});
                            common.reportLoadError(SCOPE, actions_path, "缺少字段", .{});
                            return error.MissingActions;
                        };
                        var pbuf5: [common.MAX_PATH_BUF]u8 = undefined;
                        const actions_path = common.formatPath(&pbuf5, resp_item_path, "actions", .{});
                        const actions = try cloneActions(arena_allocator, try parser.parseActions(actions_val, arena_allocator, actions_path));

                        response_rules[j] = types.ResponseRule{
                            .match = match,
                            .actions = actions,
                        };
                    }

                    break :blk response_rules;
                } else null;

                rules[i] = types.Rule{
                    .name = name,
                    .request = request,
                    .response = response,
                };
            }
            config.rules = rules;
        }
    }

    if (root.get("resources")) |resources_val| {
        if (resources_val != .null) {
            const resources_arr = switch (resources_val) {
                .array => |arr| arr,
                else => {
                    common.reportLoadError(SCOPE, "resources", "必须是数组", .{});
                    return error.InvalidResourcesArray;
                },
            };

            const resources_list = try arena_allocator.alloc(types.ResourceConfig, resources_arr.items.len);
            for (resources_arr.items, 0..) |res_val, i| {
                var pbuf: [common.MAX_PATH_BUF]u8 = undefined;
                const res_path = std.mem.print(&pbuf, "resources[{d}]", .{i}) catch "resources";
                resources_list[i] = try loader_resources.parseResource(res_val, arena_allocator, res_path);
            }
            config.resources = resources_list;
        }
    }

    common.reportLoadInfo(
        SCOPE,
        "配置文件加载完成: listeners={d}, upstreams={d}, rules={d}, resources={d}",
        .{ config.listeners.len, config.upstreams.len, config.rules.len, config.resources.len },
    );
    return .{
        .arena = out_arena,
        .value = config,
    };
}

fn parseOptionalRootString(allocator: std.mem.Allocator, value: std.json.Value, path: []const u8) !?[]const u8 {
    return switch (value) {
        .null => null,
        .string => |s| try allocator.dupe(u8, s),
        else => {
            common.reportLoadError(SCOPE, path, "必须是字符串或 null", .{});
            return error.InvalidConfigFieldType;
        },
    };
}

fn cloneStringSlice(allocator: std.mem.Allocator, items: []const []const u8) ![]const []const u8 {
    const out = try allocator.alloc([]const u8, items.len);
    for (items, 0..) |item, i| out[i] = try allocator.dupe(u8, item);
    return out;
}

fn cloneOptStringSlice(allocator: std.mem.Allocator, items: ?[]const []const u8) !?[]const []const u8 {
    return if (items) |slice| try cloneStringSlice(allocator, slice) else null;
}

fn cloneDomainMatcher(allocator: std.mem.Allocator, m: types.DomainMatcher) !types.DomainMatcher {
    return .{
        .full = try cloneOptStringSlice(allocator, m.full),
        .keyword = try cloneOptStringSlice(allocator, m.keyword),
        .suffix = try cloneOptStringSlice(allocator, m.suffix),
        .prefix = try cloneOptStringSlice(allocator, m.prefix),
        .regex = try cloneOptStringSlice(allocator, m.regex),
        .resource = try cloneOptStringSlice(allocator, m.resource),
    };
}

fn cloneAddrMatcher(allocator: std.mem.Allocator, m: types.AddrMatcher) !types.AddrMatcher {
    return .{
        .addrs = m.addrs,
        .resource = try cloneOptStringSlice(allocator, m.resource),
    };
}

fn cloneTextMatcher(allocator: std.mem.Allocator, m: types.TextMatcher) !types.TextMatcher {
    return .{
        .full = try cloneOptStringSlice(allocator, m.full),
        .keyword = try cloneOptStringSlice(allocator, m.keyword),
        .regex = try cloneOptStringSlice(allocator, m.regex),
    };
}

fn cloneRRMatch(allocator: std.mem.Allocator, rr: types.RRMatch) !types.RRMatch {
    return .{
        .type = try cloneOptStringSlice(allocator, rr.type),
        .name = if (rr.name) |n| try cloneDomainMatcher(allocator, n) else null,
        .rdata = if (rr.rdata) |rd| .{
            .addr = if (rd.addr) |a| try cloneAddrMatcher(allocator, a) else null,
            .domain = if (rd.domain) |d| try cloneDomainMatcher(allocator, d) else null,
            .text = if (rd.text) |t| try cloneTextMatcher(allocator, t) else null,
        } else null,
    };
}

fn cloneRequestMatch(allocator: std.mem.Allocator, m: types.RequestMatch) anyerror!types.RequestMatch {
    return switch (m) {
        .@"and" => |children| blk: {
            const out = try allocator.alloc(types.RequestMatch, children.len);
            for (children, 0..) |c, i| out[i] = try cloneRequestMatch(allocator, c);
            break :blk .{ .@"and" = out };
        },
        .@"or" => |children| blk: {
            const out = try allocator.alloc(types.RequestMatch, children.len);
            for (children, 0..) |c, i| out[i] = try cloneRequestMatch(allocator, c);
            break :blk .{ .@"or" = out };
        },
        .not => |child| blk: {
            const out = try allocator.create(types.RequestMatch);
            out.* = try cloneRequestMatch(allocator, child.*);
            break :blk .{ .not = out };
        },
        .rcode => |v| .{ .rcode = try cloneStringSlice(allocator, v) },
        .listener => |v| .{ .listener = try cloneStringSlice(allocator, v) },
        .mark => |v| .{ .mark = try allocator.dupe(u8, v) },
        .qname => |v| .{ .qname = try cloneDomainMatcher(allocator, v) },
        .qtype => |v| .{ .qtype = try cloneStringSlice(allocator, v) },
        .source_addr => |v| .{ .source_addr = try cloneAddrMatcher(allocator, v) },
        .flags, .exists, .edns, .time_range => m,
    };
}

fn cloneResponseMatch(allocator: std.mem.Allocator, m: types.ResponseMatch) anyerror!types.ResponseMatch {
    return switch (m) {
        .@"and" => |children| blk: {
            const out = try allocator.alloc(types.ResponseMatch, children.len);
            for (children, 0..) |c, i| out[i] = try cloneResponseMatch(allocator, c);
            break :blk .{ .@"and" = out };
        },
        .@"or" => |children| blk: {
            const out = try allocator.alloc(types.ResponseMatch, children.len);
            for (children, 0..) |c, i| out[i] = try cloneResponseMatch(allocator, c);
            break :blk .{ .@"or" = out };
        },
        .not => |child| blk: {
            const out = try allocator.create(types.ResponseMatch);
            out.* = try cloneResponseMatch(allocator, child.*);
            break :blk .{ .not = out };
        },
        .rcode => |v| .{ .rcode = try cloneStringSlice(allocator, v) },
        .answer => |v| .{ .answer = try cloneRRMatch(allocator, v) },
        .authority => |v| .{ .authority = try cloneRRMatch(allocator, v) },
        .additional => |v| .{ .additional = try cloneRRMatch(allocator, v) },
        .flags, .exists => m,
    };
}

fn cloneRecords(allocator: std.mem.Allocator, records_opt: ?[]const response_record.ResponseRecord) !?[]const response_record.ResponseRecord {
    const records = records_opt orelse return null;
    const out = try allocator.alloc(response_record.ResponseRecord, records.len);
    for (records, 0..) |rec, i| {
        var copy = rec;
        if (copy.rdata == .TXT) {
            copy.rdata = .{ .TXT = try allocator.dupe(u8, copy.rdata.TXT) };
        }
        out[i] = copy;
    }
    return out;
}

fn cloneActions(allocator: std.mem.Allocator, actions: []const types.Action) ![]const types.Action {
    const out = try allocator.alloc(types.Action, actions.len);
    for (actions, 0..) |act, i| {
        out[i] = switch (act) {
            .forward => |f| .{ .forward = .{ .upstream = try allocator.dupe(u8, f.upstream) } },
            .reply => |r| .{ .reply = .{
                .rcode = try allocator.dupe(u8, r.rcode),
                .resource = if (r.resource) |res| try allocator.dupe(u8, res) else null,
                .answer = try cloneRecords(allocator, r.answer),
                .authority = try cloneRecords(allocator, r.authority),
                .additional = try cloneRecords(allocator, r.additional),
                .ttl = r.ttl,
                .flags = r.flags,
            } },
            .reject => |r| .{ .reject = .{
                .rcode = if (r.rcode) |rc| try allocator.dupe(u8, rc) else null,
                .drop = r.drop,
            } },
            .modify => |m| .{ .modify = .{
                .set = if (m.set) |s| .{
                    .edns = if (s.edns) |e| .{
                        .ecs = if (e.ecs) |ecs| try allocator.dupe(u8, ecs) else null,
                    } else null,
                    .rdata = if (s.rdata) |rd| .{
                        .addr = try cloneOptStringSlice(allocator, rd.addr),
                        .ttl = rd.ttl,
                    } else null,
                } else null,
                .remove = m.remove,
            } },
            .@"continue" => |c| .{ .@"continue" = .{
                .mark = if (c.mark) |mk| try allocator.dupe(u8, mk) else null,
            } },
            .accept => .accept,
        };
    }
    return out;
}
