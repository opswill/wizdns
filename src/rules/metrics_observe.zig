// rules/metrics_observe.zig - rules engine metrics recording helpers

const metrics_registry = @import("../observability/metrics_registry.zig");
const metrics_lib = @import("../observability/metrics.zig");

// A synchronous evaluation owns its totals, including partial progress on error.
pub const RequestCounts = struct {
    collector: ?*metrics_lib.MetricsCollector,
    matched: usize = 0,
    continued: usize = 0,

    pub fn init() RequestCounts {
        return .{ .collector = metrics_registry.metricsCollector() };
    }

    pub fn match(self: *RequestCounts, rule_index: usize) void {
        self.matched += 1;
        if (self.collector) |collector| collector.noteRuleHit(rule_index);
    }

    pub fn publish(self: RequestCounts) void {
        if (self.collector) |collector| collector.noteRequestTotals(self.matched, self.continued);
    }
};

pub fn noteAction(action: metrics_lib.ActionKind) void {
    if (metrics_registry.metricsCollector()) |collector| {
        collector.noteAction(action);
    }
}

pub fn noteForwardAction(upstream_name: []const u8) void {
    if (metrics_registry.metricsCollector()) |collector| {
        collector.noteAction(.forward);
        collector.noteForwardAction(upstream_name);
    }
}

pub fn noteRejectAction(rcode: u8) void {
    if (metrics_registry.metricsCollector()) |collector| {
        collector.noteAction(.reject);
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
