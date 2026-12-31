// Dispatches request rules and resolves forwarding targets.
const std = @import("std");
const Upstream = @import("../upstream/mod.zig").Upstream;
const logger = @import("../observability/logger.zig");
const refresh_queue_mod = @import("refresh_queue.zig");
const action_mod = @import("../rules/action.zig");
const rules_engine_mod = @import("../rules/engine.zig");

const SCOPE = "query.pipeline";

pub const Dispatcher = struct {
    upstream: Upstream,
    upstream_map: ?*const std.StringHashMap(Upstream) = null,
    resolved_forward_targets: []const ?Upstream = &.{},
    rules_engine: ?*rules_engine_mod.RuleEngine = null,

    packet_cache: ?*@import("../cache/mod.zig").PacketCache = null,
    response_cache: ?*@import("../cache/mod.zig").ResponseCache = null,
    refresh_queue: refresh_queue_mod.RefreshQueue,
    allocator: std.mem.Allocator,

    pub fn variesBySource(self: *const Dispatcher) bool {
        return if (self.rules_engine) |engine| engine.predicates.vary_by_source else false;
    }

    /// Executes request rules from the requested continuation point.
    pub fn evaluateRequestPhase(
        self: *Dispatcher,
        context: anytype,
        continue_from_index: ?usize,
        request_id: []const u8,
    ) !rules_engine_mod.RuleEngine.RequestEvalResult {
        if (self.rules_engine) |engine| {
            return engine.evaluateNormalizedRequestFromIndex(context, continue_from_index) catch |err| {
                logger.errWithId(SCOPE, request_id, "规则引擎评估失败: {any}", .{err});
                return err;
            };
        }

        return rules_engine_mod.RuleEngine.RequestEvalResult{ .action = .{ .forward = .{ .default = {} } } };
    }

    pub fn resolveForwardTarget(self: *const Dispatcher, target: action_mod.ForwardTarget, target_index: ?u32) !Upstream {
        return switch (target) {
            .default => self.upstream,
            .named => |name| blk: {
                if (target_index) |idx| {
                    if (idx < self.resolved_forward_targets.len) {
                        break :blk self.resolved_forward_targets[idx] orelse return error.UpstreamNotFound;
                    }
                }
                const map = self.upstream_map orelse return error.UpstreamMapUnavailable;
                break :blk map.get(name) orelse return error.UpstreamNotFound;
            },
        };
    }
};
