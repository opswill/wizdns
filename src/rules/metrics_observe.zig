// rules/metrics_observe.zig - rules engine metrics recording helpers

const metrics_registry = @import("../observability/metrics_registry.zig");
const metrics_lib = @import("../observability/metrics.zig");

pub fn noteAction(action: metrics_lib.ActionKind) void {
    if (metrics_registry.metricsCollector()) |collector| {
        collector.noteAction(action);
    }
}

pub fn noteForwardAction(upstream_name: []const u8) void {
    if (metrics_registry.metricsCollector()) |collector| {
        collector.noteForwardAction(upstream_name);
    }
}

pub fn noteRejectAction(rcode: u8) void {
    if (metrics_registry.metricsCollector()) |collector| {
        collector.noteRejectAction(rcode);
    }
}

pub fn noteRuleEvaluation(phase: metrics_lib.RulePhase) void {
    if (metrics_registry.metricsCollector()) |collector| {
        collector.noteRuleEvaluation(phase);
    }
}

pub fn noteRuleMatched(phase: metrics_lib.RulePhase, rule_index: ?usize) void {
    if (metrics_registry.metricsCollector()) |collector| {
        collector.noteRuleMatched(phase);
        if (rule_index) |idx| {
            collector.noteRuleHit(idx);
        }
    }
}

pub fn noteRuleNoMatch(phase: metrics_lib.RulePhase) void {
    if (metrics_registry.metricsCollector()) |collector| {
        collector.noteRuleNoMatch(phase);
    }
}
