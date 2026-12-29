// Request and response rule evaluation.
const std = @import("std");
const types = @import("../config/mod.zig").types;
const request_match = @import("request_match.zig");
const response_match = @import("response_match.zig");
const rules_log = @import("logging.zig");
const eval_types = @import("eval_types.zig");
const metrics_observe = @import("metrics_observe.zig");
const response_actions = @import("response_actions.zig");
const request_actions = @import("request_actions.zig");
const request_index_mod = @import("request_index.zig");
const predicates_mod = @import("predicates.zig");
const logger = @import("../observability/logger.zig");
const packet = @import("../wire/dns/mod.zig");
const edns_mod = @import("../wire/dns/edns/mod.zig");
const ResourceManager = @import("../resources/mod.zig").ResourceManager;

const SCOPE = "rules.engine";

pub const RuleEngine = struct {
    rules: []const types.Rule,
    resource_manager: ?*ResourceManager,
    allocator: std.mem.Allocator,
    request_index: request_index_mod.RequestIndex,
    predicates: predicates_mod.Predicates,

    pub fn init(
        rules: []const types.Rule,
        resource_manager: ?*ResourceManager,
        allocator: std.mem.Allocator,
    ) !RuleEngine {
        var predicates = try predicates_mod.Predicates.build(allocator, rules, resource_manager);
        errdefer predicates.deinit();
        const request_index = try request_index_mod.RequestIndex.build(allocator, rules, &predicates);

        const engine = RuleEngine{
            .rules = rules,
            .resource_manager = resource_manager,
            .allocator = allocator,
            .request_index = request_index,
            .predicates = predicates,
        };
        logger.info(SCOPE, "规则引擎已初始化: rules={d}", .{rules.len});
        return engine;
    }

    pub fn deinit(self: *RuleEngine) void {
        self.request_index.deinit();
        self.predicates.deinit();
    }

    pub const RequestEvalResult = eval_types.RequestEvalResult;

    pub fn evaluateRequest(
        self: *RuleEngine,
        context: *const request_match.RequestMatchContext,
    ) !RequestEvalResult {
        return self.evaluateRequestFromIndex(context, null);
    }

    pub fn evaluateRequestFromIndex(
        self: *RuleEngine,
        context: *const request_match.RequestMatchContext,
        start_index: ?usize,
    ) !RequestEvalResult {
        var checked = context.*;
        var lower_buf: [packet.name.MAX_WIRE_BYTES]u8 = undefined;
        if (checked.query_domain_lower) |domain| {
            for (domain) |ch| {
                if (!std.ascii.isUpper(ch)) continue;
                if (domain.len <= lower_buf.len) {
                    checked.query_domain_lower = std.ascii.lowerString(&lower_buf, domain);
                } else {
                    checked.query_domain = domain;
                    checked.query_domain_lower = null;
                }
                break;
            }
        }
        return self.evaluateNormalizedRequestFromIndex(&checked, start_index);
    }

    /// Operation already lowercases the original question on entry and continuation.
    pub fn evaluateNormalizedRequestFromIndex(self: *RuleEngine, context: *const request_match.RequestMatchContext, start_index: ?usize) !RequestEvalResult {
        const request_id = context.request_id;
        const result_allocator = context.result_allocator orelse self.allocator;

        if (self.rules.len == 0) {
            rules_log.debugWithOptionalId(SCOPE, request_id, "未配置规则: action=use_default_upstream", .{});
            return .{ .action = .{ .forward = .{ .default = {} } } };
        }

        metrics_observe.noteRuleEvaluation(.request);

        const start_idx = start_index orelse 0;
        if (start_idx >= self.rules.len) {
            rules_log.debugWithOptionalId(SCOPE, request_id, "起始规则索引越界: action=use_default_upstream", .{});
            return .{ .action = .{ .forward = .{ .default = {} } } };
        }

        var scratch: predicates_mod.Scratch = .{};
        defer scratch.deinit();
        var match_context = context.*;
        match_context.scratch = &scratch;
        match_context.predicates = &self.predicates;

        var candidates: request_index_mod.SmallCandidateSet = .{};
        if (!self.request_index.populateCandidates(&candidates, &match_context, start_idx)) {
            return @call(.never_inline, evaluateWithLargeCandidates, .{ self, &match_context, start_idx, result_allocator });
        }
        return self.runCandidates(&candidates, &match_context, result_allocator);
    }

    fn evaluateWithLargeCandidates(
        self: *const RuleEngine,
        match_context: *request_match.RequestMatchContext,
        start_idx: usize,
        result_allocator: std.mem.Allocator,
    ) !RequestEvalResult {
        var candidates: request_index_mod.CandidateSet = .{};
        const ok = self.request_index.populateCandidates(&candidates, match_context, start_idx);
        std.debug.assert(ok);
        return self.runCandidates(&candidates, match_context, result_allocator);
    }

    pub fn hasResponseRules(self: *const RuleEngine, rule_index: ?usize) bool {
        const idx = rule_index orelse return false;
        if (idx >= self.predicates.rules.len) return false;
        return self.predicates.rules[idx].response_steps.len > 0;
    }

    fn runCandidates(
        self: *const RuleEngine,
        candidates: anytype,
        match_context: *request_match.RequestMatchContext,
        result_allocator: std.mem.Allocator,
    ) !RequestEvalResult {
        const request_id = match_context.request_id;
        const nodes = self.predicates.request_nodes.items;
        const all_steps = self.predicates.request_steps.items;
        const all_actions = self.predicates.actions.items;
        const compiled_rules = self.predicates.rules;

        while (candidates.next()) |candidate| {
            const step = &all_steps[candidate.step_flat_index];

            match_context.proven_node = candidate.proven_node;
            const matched = try request_match.evaluateCompiledRequestMatch(
                nodes,
                step.root_node,
                match_context,
                result_allocator,
            );

            if (matched) {
                metrics_observe.noteRuleMatched(.request, step.rule_index);
                rules_log.debugWithOptionalId(SCOPE, request_id, "请求匹配规则: rule={s} rule_index={d} step_index={d}", .{ compiled_rules[step.rule_index].name, step.rule_index + 1, step.step_index + 1 });

                const outcome = try request_actions.process(result_allocator, self.resource_manager, step.actions.slice(all_actions), match_context);

                if (outcome.continue_rule) {
                    candidates.skipRule(step.rule_index);
                    if (outcome.has_mark and !candidates.has_mark_fallback) {
                        self.request_index.activateMarkFallback(candidates, step.rule_index);
                    }
                    continue;
                }

                if (outcome.action) |action| {
                    return .{
                        .action = action,
                        .modified_packet = outcome.modified_packet,
                        .matched_rule_index = step.rule_index,
                        .forward_target_index = outcome.forward_target_index,
                    };
                }
            }
        }

        rules_log.debugWithOptionalId(SCOPE, request_id, "请求未匹配规则: action=use_default_upstream", .{});
        metrics_observe.noteRuleNoMatch(.request);
        return .{ .action = .{ .forward = .{ .default = {} } } };
    }

    pub fn evaluateResponse(
        self: *const RuleEngine,
        response_packet: []const u8,
        response_header: packet.DnsHeader,
        original_query_packet: ?[]const u8,
        request_id: ?[]const u8,
        rule_index: ?usize,
        result_allocator: std.mem.Allocator,
    ) !eval_types.ResponseEvalResult {
        const idx = rule_index orelse return .{};
        if (idx >= self.predicates.rules.len) return .{};
        const rule = &self.predicates.rules[idx];
        if (rule.response_steps.len == 0) return .{};

        var scratch: predicates_mod.Scratch = .{};
        defer scratch.deinit();
        const opt = try edns_mod.parser.parseView(response_packet, if (self.predicates.needsResponseOptions(idx)) result_allocator else null);
        defer if (opt) |view| view.deinitView(result_allocator);
        const context = response_match.ResponseMatchContext{
            .request_id = request_id,
            .resource_manager = self.resource_manager,
            .predicates = &self.predicates,
            .scratch = &scratch,
            .response_packet = response_packet,
            .response_header = response_header,
            .response_edns = opt,
        };

        metrics_observe.noteRuleEvaluation(.response);
        var parse_cache = packet.response_sections.Cache.init(result_allocator);
        defer parse_cache.deinit();
        const nodes = self.predicates.response_nodes.items;
        const steps = rule.response_steps.slice(self.predicates.response_steps.items);
        const all_actions = self.predicates.actions.items;
        for (steps, 0..) |*step, step_idx| {
            if (!try response_match.evaluateCompiledResponseMatchWithCache(nodes, step.root_node, &context, result_allocator, &parse_cache)) continue;
            metrics_observe.noteRuleMatched(.response, idx);
            rules_log.debugWithOptionalId(SCOPE, request_id, "响应匹配规则: rule={s} step_index={d}", .{ rule.name, step_idx + 1 });
            return response_actions.process(result_allocator, step.actions.slice(all_actions), &context, original_query_packet, idx);
        }

        metrics_observe.noteRuleNoMatch(.response);
        return .{};
    }
};
