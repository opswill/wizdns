// Executes the action chain of a matched response rule.

const std = @import("std");
const types = @import("../config/mod.zig").types;
const packet = @import("../wire/dns/mod.zig");
const action = @import("action.zig");
const ResponseEvalResult = @import("eval_types.zig").ResponseEvalResult;
const ResponseMatchContext = @import("response_match.zig").ResponseMatchContext;
const metrics = @import("metrics_observe.zig");
const reply = @import("reply.zig");
const rules_log = @import("logging.zig");

const SCOPE = "rules.engine";

pub fn process(
    allocator: std.mem.Allocator,
    actions: []const types.Action,
    context: *const ResponseMatchContext,
    original_query: ?[]const u8,
    rule_index: usize,
) !ResponseEvalResult {
    const request_id = context.request_id;
    const response = context.response_packet.?;
    var edits: action.PacketEdits = .{};
    defer edits.deinit(allocator);
    var effective_rcode: ?u16 = null;

    for (actions) |item| {
        switch (item) {
            .modify => |modify| {
                if (!try edits.apply(&modify, .{
                    .dns_packet = response,
                    .edns_opt = context.response_edns,
                    .allocator = allocator,
                    .request_id = request_id orelse "",
                })) continue;
                metrics.noteAction(.modify);
                const header = packet.parseHeader(edits.packet.?) catch |err| {
                    rules_log.errWithOptionalId(SCOPE, request_id, "响应头解析失败: error={any}", .{err});
                    return err;
                };
                const extended: u16 = if (edits.opt) |opt| opt.extended_rcode else 0;
                effective_rcode = (extended << 4) | header.rcode;
            },
            .accept => return .{ .modified_packet = edits.takePacket(), .effective_rcode = effective_rcode },
            .@"continue" => |cont| {
                metrics.noteAction(.continue_kind);
                return .{ .continue_from_index = rule_index + 1, .continue_mark = cont.mark };
            },
            .reject => |reject| {
                if (reject.drop orelse false) {
                    metrics.noteAction(.drop);
                    return .{ .action = .reject_drop };
                }
                const token = reject.rcode orelse return error.InvalidRejectAction;
                const rcode = action.parseRcode(token) catch |err| {
                    rules_log.errWithOptionalId(SCOPE, request_id, "RCODE 解析失败: error={any}", .{err});
                    return err;
                };
                metrics.noteAction(.reject);
                metrics.noteRejectAction(rcode);
                return .{ .action = .{ .reject_rcode = rcode } };
            },
            .reply => |rep| {
                // Preserve the client's question casing and RD flag when available.
                const base = original_query orelse edits.packet orelse response;
                var name: [packet.name.MAX_WIRE_BYTES]u8 = undefined;
                const question = packet.parseQueryIntoBuffer(base, &name) catch |err| {
                    rules_log.errWithOptionalId(SCOPE, request_id, "reply(响应阶段) 解析 Question 失败: error={any}", .{err});
                    return err;
                };
                if (rep.resource) |resource| {
                    return .{ .action = try reply.buildFromResource(context.resource_manager, rep, resource, question.name, question.qtype, base, request_id, allocator) };
                }
                const body = reply.buildFromSections(rep, base, question.qtype, allocator) catch |err| {
                    rules_log.errWithOptionalId(SCOPE, request_id, "reply(响应阶段) 构建响应失败: error={any}", .{err});
                    return err;
                };
                metrics.noteAction(.reply);
                return .{ .action = .{ .reply_response = body } };
            },
            .forward => {
                rules_log.errWithOptionalId(SCOPE, request_id, "响应阶段不支持 forward action", .{});
                return error.InvalidActionForPhase;
            },
        }
    }

    rules_log.errWithOptionalId(SCOPE, request_id, "响应规则 actions 缺少终止动作", .{});
    return error.NoTerminatingAction;
}
