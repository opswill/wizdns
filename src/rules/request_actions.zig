// rules/request_actions.zig - request-phase rule action execution.

const std = @import("std");
const ResourceManager = @import("../resources/mod.zig").ResourceManager;
const logger = @import("../observability/logger.zig");
const action_mod = @import("action.zig");
const eval_types = @import("eval_types.zig");
const metrics_observe = @import("metrics_observe.zig");
const predicates_mod = @import("predicates.zig");
const reply_mod = @import("reply.zig");
const request_match = @import("request_match.zig");

const SCOPE = "rules.engine";

pub inline fn process(
    evaluation: *const request_match.Evaluation,
    resource_manager: ?*ResourceManager,
    actions: []const predicates_mod.CompiledAction,
) !eval_types.RequestActionOutcome {
    var cache_allowed = true;
    var remaining = actions;
    while (remaining.len != 0) : (remaining = remaining[1..]) switch (remaining[0]) {
        .@"continue" => |*mark| return continueRule(evaluation.allocator, evaluation.context.marks, mark),
        .forward => |fwd| return forward(evaluation.context.request_id orelse "", fwd, null, cache_allowed),
        .reject_drop, .reject_rcode => return reject(evaluation.context.request_id orelse "", &remaining[0]),
        .modify => |mod| {
            if (mod.packet_action != null) break;
            cache_allowed = mod.cache orelse cache_allowed;
            metrics_observe.noteAction(.modify);
        },
        else => break,
    };
    return processEditsAndTerminal(evaluation, resource_manager, remaining, cache_allowed);
}

fn forward(request_id: []const u8, fwd: @FieldType(predicates_mod.CompiledAction, "forward"), modified: ?[]u8, cache_allowed: bool) eval_types.RequestActionOutcome {
    const upstream = fwd.upstream;
    logger.debugWithId(SCOPE, request_id, "执行动作: type=forward upstream={s}", .{upstream});
    metrics_observe.noteForwardAction(upstream);
    return .{
        .action = .{ .forward = .{ .named = upstream } },
        .modified_packet = modified,
        .forward_target_index = fwd.target_index,
        .cache_allowed = cache_allowed,
    };
}

fn reject(request_id: []const u8, action: *const predicates_mod.CompiledAction) !eval_types.RequestActionOutcome {
    switch (action.*) {
        .reject_drop => {
            logger.debugWithId(SCOPE, request_id, "执行动作: type=reject_drop", .{});
            metrics_observe.noteAction(.drop);
            return .{ .action = .reject_drop };
        },
        .reject_rcode => |rej| {
            const rcode = rej.code orelse action_mod.parseRcode(rej.token) catch |err| {
                logger.errWithId(SCOPE, request_id, "RCODE 解析失败: error={any}", .{err});
                return err;
            };
            logger.debugWithId(SCOPE, request_id, "执行动作: type=reject_rcode value={s} numeric={d}", .{ rej.token, rcode });
            metrics_observe.noteRejectAction(rcode);
            return .{ .action = .{ .reject_rcode = rcode } };
        },
        else => unreachable,
    }
}

inline fn continueRule(allocator: std.mem.Allocator, marks_opt: ?*request_match.MarkList, mark_opt: *const ?predicates_mod.CompiledMark) !eval_types.RequestActionOutcome {
    var first_mark = false;
    if (mark_opt.*) |*mark| {
        if (marks_opt) |marks| {
            first_mark = try putMark(allocator, marks, mark);
        }
    }
    return .{ .continue_rule = true, .first_mark = first_mark };
}

fn putMark(allocator: std.mem.Allocator, marks: *request_match.MarkList, mark: *const predicates_mod.CompiledMark) !bool {
    const entry = try marks.getOrPutAdapted(allocator, mark, predicates_mod.CompiledMark.Lookup{});
    if (entry.found_existing) return false;
    entry.key_ptr.* = mark.name;
    // Marks only accumulate. Only insertion at index zero enables mark predicates.
    return entry.index == 0;
}

fn processEditsAndTerminal(
    evaluation: *const request_match.Evaluation,
    resource_manager: ?*ResourceManager,
    actions: []const predicates_mod.CompiledAction,
    initial_cache_allowed: bool,
) !eval_types.RequestActionOutcome {
    const context = evaluation.context;
    const result_allocator = evaluation.allocator;
    const request_id = context.request_id orelse "";
    var cache_allowed = initial_cache_allowed;
    var edits: action_mod.PacketEdits = .{};
    defer edits.deinit(result_allocator);

    for (actions) |*compiled| {
        switch (compiled.*) {
            .modify => |mod| {
                cache_allowed = mod.cache orelse cache_allowed;
                const packet_action = mod.packet_action orelse {
                    metrics_observe.noteAction(.modify);
                    continue;
                };
                if (try edits.apply(packet_action, .{
                    .dns_packet = context.request_packet orelse return error.NoDnsPacket,
                    .compiled_ecs = mod.ecs,
                    .edns_opt = context.request_edns,
                    .allocator = result_allocator,
                    .request_id = request_id,
                }, if (mod.has_following_modify) .header_only else .none)) metrics_observe.noteAction(.modify);
            },
            .@"continue" => |*mark| return continueRule(result_allocator, context.marks, mark),
            .forward => |fwd| return forward(request_id, fwd, edits.takePacket(), cache_allowed),
            .reply => |rep_info| {
                const rep = rep_info.action.*;
                if (rep.resource) |res_name| {
                    const query_domain = context.query_domain_lower orelse context.query_domain orelse {
                        logger.errWithId(SCOPE, request_id, "reply(resource) 缺少查询域名", .{});
                        return error.MissingQueryDomain;
                    };
                    const qtype = context.query_type orelse {
                        logger.errWithId(SCOPE, request_id, "reply(resource) 缺少查询类型", .{});
                        return error.MissingQueryType;
                    };
                    const query_packet = edits.packet orelse context.request_packet orelse {
                        logger.errWithId(SCOPE, request_id, "缺少 DNS 查询包", .{});
                        return error.NoDnsPacket;
                    };

                    const bound = if (evaluation.predicates.manager == resource_manager) rep_info.bound_resource else null;
                    return .{ .action = try reply_mod.buildFromResource(resource_manager, bound, rep, res_name, query_domain, qtype, query_packet, context.request_id, result_allocator) };
                }

                const query_packet = edits.packet orelse context.request_packet orelse {
                    logger.errWithId(SCOPE, request_id, "reply 缺少 DNS 查询包", .{});
                    return error.NoDnsPacket;
                };
                const qtype = context.query_type orelse {
                    logger.errWithId(SCOPE, request_id, "reply 缺少查询类型", .{});
                    return error.MissingQueryType;
                };

                const response = reply_mod.buildFromSections(rep, rep_info.code, query_packet, qtype, result_allocator) catch |err| {
                    logger.errWithId(SCOPE, request_id, "reply 响应构建失败: error={any}", .{err});
                    return err;
                };

                metrics_observe.noteAction(.reply);
                return .{ .action = .{ .reply_response = response } };
            },
            .reject_drop, .reject_rcode => return reject(request_id, compiled),
            .reject_invalid => return error.InvalidRejectAction,
            .accept => {
                logger.errWithId(SCOPE, request_id, "请求阶段不支持 accept action", .{});
                return error.InvalidActionForPhase;
            },
        }
    }

    logger.errWithId(SCOPE, request_id, "规则 actions 缺少终止动作", .{});
    return error.NoTerminatingAction;
}
