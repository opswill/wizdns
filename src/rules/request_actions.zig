// rules/request_actions.zig - request-phase rule action execution.

const std = @import("std");
const types = @import("../config/mod.zig").types;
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
    var edits: action_mod.PacketEdits = .{};
    defer edits.deinit(result_allocator);

    for (actions) |action| {
        switch (action) {
            .modify => |modify_action| {
                if (try edits.apply(&modify_action, .{
                    .dns_packet = context.request_packet orelse return error.NoDnsPacket,
                    .edns_opt = context.request_edns,
                    .allocator = result_allocator,
                    .request_id = request_id,
                })) metrics_observe.noteAction(.modify);
            },
            .@"continue" => |cont| {
                if (cont.mark) |mark| {
                    if (context.marks) |marks| try request_match.appendMark(marks, result_allocator, mark);
                }
                metrics_observe.noteAction(.continue_kind);
                return .{ .continue_rule = true };
            },
            .forward => |fwd| {
                logger.debugWithId(SCOPE, request_id, "执行动作: type=forward upstream={s}", .{fwd.upstream});
                metrics_observe.noteAction(.forward);
                metrics_observe.noteForwardAction(fwd.upstream);
                return .{
                    .action = .{ .forward = .{ .named = fwd.upstream } },
                    .modified_packet = edits.takePacket(),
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
                    const query_packet = edits.packet orelse context.request_packet orelse {
                        logger.errWithId(SCOPE, request_id, "缺少 DNS 查询包", .{});
                        return error.NoDnsPacket;
                    };

                    return .{ .action = try reply_mod.buildFromResource(resource_manager, rep, res_name, query_domain, qtype, query_packet, context.request_id, result_allocator) };
                }

                const query_packet = edits.packet orelse context.request_packet orelse {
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

                metrics_observe.noteAction(.reply);
                return .{ .action = .{ .reply_response = response } };
            },
            .reject => |rej| {
                if (rej.drop orelse false) {
                    logger.debugWithId(SCOPE, request_id, "执行动作: type=reject_drop", .{});
                    metrics_observe.noteAction(.drop);
                    return .{ .action = .reject_drop };
                }
                if (rej.rcode) |rcode_str| {
                    const rcode = action_mod.parseRcode(rcode_str) catch |err| {
                        logger.errWithId(SCOPE, request_id, "RCODE 解析失败: error={any}", .{err});
                        return err;
                    };
                    logger.debugWithId(SCOPE, request_id, "执行动作: type=reject_rcode value={s} numeric={d}", .{ rcode_str, rcode });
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
