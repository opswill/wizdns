// rules/request_actions.zig - request-phase rule action execution.

const std = @import("std");
const types = @import("../config/mod.zig").types;
const edns_mod = @import("../wire/dns/edns/mod.zig");
const ResourceManager = @import("../resources/mod.zig").ResourceManager;
const logger = @import("../observability/logger.zig");
const action_mod = @import("action.zig");
const eval_types = @import("eval_types.zig");
const metrics_observe = @import("metrics_observe.zig");
const reply_mod = @import("reply.zig");
const request_match = @import("request_match.zig");

const SCOPE = "rules.engine";

pub fn process(
    result_allocator: std.mem.Allocator,
    resource_manager: ?*ResourceManager,
    actions: []const types.Action,
    context: *const request_match.RequestMatchContext,
) !eval_types.RequestActionOutcome {
    const request_id = context.request_id orelse "";
    var modified_packet: ?[]u8 = null;
    errdefer if (modified_packet) |pkt| result_allocator.free(pkt);
    var current_edns_opt = context.request_edns;
    var current_packet = context.request_packet;

    var owned_parsed_edns: ?edns_mod.EdnsOpt = null;
    defer if (owned_parsed_edns) |*opt| opt.deinitView(result_allocator);

    for (actions) |action| {
        switch (action) {
            .modify => |modify_action| {
                const pkt = current_packet orelse return error.NoDnsPacket;
                var modify_context = action_mod.ModifyContext{
                    .dns_packet = pkt,
                    .edns_opt = current_edns_opt,
                    .allocator = result_allocator,
                    .request_id = request_id,
                };

                const new_packet = try action_mod.executeModifyAction(&modify_action, &modify_context);
                if (new_packet) |pkt_new| {
                    const parsed_edns = edns_mod.parseEdnsFromPacket(pkt_new, result_allocator) catch |err| {
                        result_allocator.free(pkt_new);
                        return err;
                    };
                    if (owned_parsed_edns) |*opt| opt.deinitView(result_allocator);
                    if (modified_packet) |old| {
                        result_allocator.free(old);
                    }
                    modified_packet = pkt_new;
                    current_packet = pkt_new;
                    owned_parsed_edns = parsed_edns;
                    current_edns_opt = owned_parsed_edns;
                    metrics_observe.noteAction(.modify);
                }
            },
            .@"continue" => |cont| {
                if (cont.mark) |m| {
                    if (context.marks) |marks_ptr| {
                        var exists = false;
                        for (marks_ptr.items) |existing| {
                            if (std.mem.eql(u8, existing, m)) {
                                exists = true;
                                break;
                            }
                        }
                        if (!exists) {
                            try marks_ptr.append(result_allocator, m);
                        }
                    }
                }

                if (modified_packet) |pkt| {
                    result_allocator.free(pkt);
                }
                metrics_observe.noteAction(.continue_kind);
                return .{ .continue_rule = true, .modified_packet = null };
            },
            .forward => |fwd| {
                logger.debugWithId(SCOPE, request_id, "执行动作: type=forward upstream={s}", .{fwd.upstream});
                metrics_observe.noteAction(.forward);
                metrics_observe.noteForwardAction(fwd.upstream);
                return .{
                    .action = .{ .forward = .{ .named = fwd.upstream } },
                    .modified_packet = modified_packet,
                };
            },
            .reply => |rep| {
                if (rep.resource) |res_name| {
                    const query_domain = context.query_domain orelse {
                        logger.errWithId(SCOPE, request_id, "reply(resource) 缺少查询域名", .{});
                        return error.MissingQueryDomain;
                    };
                    const qtype = context.query_type orelse {
                        logger.errWithId(SCOPE, request_id, "reply(resource) 缺少查询类型", .{});
                        return error.MissingQueryType;
                    };
                    const query_packet = current_packet orelse {
                        logger.errWithId(SCOPE, request_id, "缺少 DNS 查询包", .{});
                        return error.NoDnsPacket;
                    };

                    switch (try reply_mod.buildFromResource(resource_manager, rep, res_name, query_domain, qtype, query_packet, context.request_id, result_allocator)) {
                        .response => |response| {
                            if (modified_packet) |pkt| result_allocator.free(pkt);
                            metrics_observe.noteAction(.reply);
                            return .{ .action = .{ .reply_response = response } };
                        },
                        .nxdomain => {
                            if (modified_packet) |pkt| result_allocator.free(pkt);
                            metrics_observe.noteAction(.reject);
                            metrics_observe.noteRejectAction(3);
                            return .{ .action = .{ .reject_rcode = 3 } };
                        },
                    }
                }

                const query_packet = current_packet orelse {
                    logger.errWithId(SCOPE, request_id, "reply 缺少 DNS 查询包", .{});
                    return error.NoDnsPacket;
                };
                const qtype = context.query_type orelse {
                    logger.errWithId(SCOPE, request_id, "reply 缺少查询类型", .{});
                    return error.MissingQueryType;
                };

                const response = reply_mod.buildFromSections(rep, query_packet, qtype, result_allocator) catch |err| {
                    logger.errWithId(SCOPE, request_id, "reply 响应构建失败: error={any}", .{err});
                    return err;
                };

                if (modified_packet) |pkt| result_allocator.free(pkt);
                metrics_observe.noteAction(.reply);
                return .{ .action = .{ .reply_response = response } };
            },
            .reject => |rej| {
                if (rej.drop) |should_drop| {
                    if (should_drop) {
                        logger.debugWithId(SCOPE, request_id, "执行动作: type=reject_drop", .{});
                        if (modified_packet) |pkt| {
                            result_allocator.free(pkt);
                        }
                        metrics_observe.noteAction(.drop);
                        return .{ .action = .{ .reject_drop = {} } };
                    }
                }
                if (rej.rcode) |rcode_str| {
                    const rcode = action_mod.parseRcode(rcode_str) catch |err| {
                        logger.errWithId(SCOPE, request_id, "RCODE 解析失败: error={any}", .{err});
                        return err;
                    };
                    logger.debugWithId(SCOPE, request_id, "执行动作: type=reject_rcode value={s} numeric={d}", .{ rcode_str, rcode });
                    if (modified_packet) |pkt| {
                        result_allocator.free(pkt);
                    }
                    metrics_observe.noteAction(.reject);
                    metrics_observe.noteRejectAction(rcode);
                    return .{ .action = .{ .reject_rcode = rcode } };
                }
                return error.InvalidRejectAction;
            },
            .accept => {
                logger.errWithId(SCOPE, request_id, "请求阶段不支持 accept action", .{});
                return error.InvalidActionForPhase;
            },
        }
    }

    logger.errWithId(SCOPE, request_id, "规则 actions 缺少终止动作", .{});
    return error.NoTerminatingAction;
}
