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
    resource_manager: ?*ResourceManager,
    allocator: std.mem.Allocator,
    request_index: request_index_mod.RequestIndex,
    predicates: predicates_mod.Predicates,

    pub fn init(
        rules: []const types.Rule,
        resource_manager: ?*ResourceManager,
        allocator: std.mem.Allocator,
    ) !RuleEngine {
        var request_index = request_index_mod.RequestIndex{ .allocator = allocator };
        errdefer request_index.deinit();
        const predicates = try predicates_mod.Predicates.build(allocator, rules, resource_manager, &request_index);

        const engine = RuleEngine{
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
        if (context.query_domain_lower) |domain| {
            if (packet.name.hasUpperAscii(domain))
                return @call(.never_inline, evaluateMixedCase, .{ self, context, start_index, domain });
        }
        return self.evaluateNormalizedRequestFromIndex(context, start_index);
    }

    fn evaluateMixedCase(self: *RuleEngine, context: *const request_match.RequestMatchContext, start_index: ?usize, domain: []const u8) !RequestEvalResult {
        var lower_buf: [packet.name.MAX_PRESENTATION_BYTES]u8 = undefined;
        var checked = context.*;
        if (domain.len <= lower_buf.len) {
            checked.query_domain_lower = std.ascii.lowerString(&lower_buf, domain);
        } else {
            checked.query_domain = domain;
            checked.query_domain_lower = null;
        }
        return self.evaluateNormalizedRequestFromIndex(&checked, start_index);
    }

    /// Operation already lowercases the original question on entry and continuation.
    pub fn evaluateNormalizedRequestFromIndex(self: *RuleEngine, context: *const request_match.RequestMatchContext, start_index: ?usize) !RequestEvalResult {
        const request_id = context.request_id;
        const result_allocator = context.result_allocator orelse self.allocator;

        if (self.predicates.rules.len == 0) {
            rules_log.debugWithOptionalId(SCOPE, request_id, "未配置规则: action=use_default_upstream", .{});
            return .{ .action = .{ .forward = .{ .default = {} } } };
        }

        metrics_observe.noteRuleEvaluation(.request);

        const start_idx = start_index orelse 0;
        if (start_idx >= self.predicates.rules.len) {
            rules_log.debugWithOptionalId(SCOPE, request_id, "起始规则索引越界: action=use_default_upstream", .{});
            return .{ .action = .{ .forward = .{ .default = {} } } };
        }

        var candidates: request_index_mod.SmallCandidateSet = undefined;
        if (!self.request_index.populateCandidates(&candidates, context, start_idx)) {
            return @call(.never_inline, evaluateWithLargeCandidates, .{ self, context, start_idx, result_allocator });
        }
        return self.runCandidates(&candidates, context, result_allocator);
    }

    fn evaluateWithLargeCandidates(
        self: *const RuleEngine,
        context: *const request_match.RequestMatchContext,
        start_idx: usize,
        result_allocator: std.mem.Allocator,
    ) !RequestEvalResult {
        var candidates: request_index_mod.CandidateSet = undefined;
        const ok = self.request_index.populateCandidates(&candidates, context, start_idx);
        std.debug.assert(ok);
        return self.runCandidates(&candidates, context, result_allocator);
    }

    pub fn hasResponseRules(self: *const RuleEngine, rule_index: ?usize) bool {
        const idx = rule_index orelse return false;
        if (idx >= self.predicates.rules.len) return false;
        return self.predicates.rules[idx].response_steps.len > 0;
    }

    fn runCandidates(
        self: *const RuleEngine,
        candidates: anytype,
        context: *const request_match.RequestMatchContext,
        result_allocator: std.mem.Allocator,
    ) !RequestEvalResult {
        const request_id = context.request_id;
        if (candidates.count == 0) return noMatch(request_id);
        var evaluation = request_match.Evaluation{
            .context = context,
            .predicates = &self.predicates,
            .allocator = result_allocator,
        };
        defer evaluation.scratch.deinit();
        var counts = metrics_observe.RequestCounts.init();
        defer counts.publish();
        const all_steps = self.predicates.request_steps.items;
        const all_actions = self.predicates.actions.items;
        const compiled_rules = self.predicates.rules;

        while (candidates.next()) |candidate| {
            const step = &all_steps[candidate.step_flat_index];

            if (try evaluation.matchesStep(step.root_node, candidate.proven_node)) {
                counts.match(candidate.rule_index);
                rules_log.debugWithOptionalId(SCOPE, request_id, "请求匹配规则: rule={s} rule_index={d} step_index={d}", .{ compiled_rules[candidate.rule_index].name, candidate.rule_index + 1, step.step_index + 1 });

                const outcome = try request_actions.process(&evaluation, self.resource_manager, step.actions.slice(all_actions));

                if (outcome.continue_rule) {
                    counts.continued += 1;
                    // next() consumed every copy of this step. Each rule starts at step zero.
                    const next_step = @as(usize, candidate.step_flat_index) + 1;
                    if (next_step < all_steps.len and all_steps[next_step].step_index != 0)
                        candidates.skipRule(candidate.rule_index);
                    if (outcome.first_mark) {
                        candidates.addMarkFallback(self.request_index.mark_fallback.items, candidate.rule_index);
                    }
                    continue;
                }

                if (outcome.action) |action| {
                    return .{
                        .action = action,
                        .modified_packet = outcome.modified_packet,
                        .matched_rule_index = candidate.rule_index,
                        .forward_target_index = outcome.forward_target_index,
                        .cache_allowed = outcome.cache_allowed,
                    };
                }
            }
        }

        return noMatch(request_id);
    }

    fn noMatch(request_id: ?[]const u8) RequestEvalResult {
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
        return self.evaluateResponseWithLayout(response_packet, response_header, original_query_packet, request_id, rule_index, result_allocator, null);
    }

    /// The layout must belong to this exact unmodified response.
    pub fn evaluateResponseWithLayout(
        self: *const RuleEngine,
        response_packet: []const u8,
        response_header: packet.DnsHeader,
        original_query_packet: ?[]const u8,
        request_id: ?[]const u8,
        rule_index: ?usize,
        result_allocator: std.mem.Allocator,
        layout: ?packet.response_validation.Layout,
    ) !eval_types.ResponseEvalResult {
        const idx = rule_index orelse return .{};
        if (idx >= self.predicates.rules.len) return .{};
        const rule = &self.predicates.rules[idx];
        if (rule.response_steps.len == 0) return .{};

        var scratch: predicates_mod.Scratch = .{};
        defer scratch.deinit();
        // Initialize in place so the unused name and record buffers are not copied.
        var parse_cache: packet.response_sections.Cache = .{ .allocator = result_allocator };
        defer parse_cache.deinit();
        const opt = if (layout) |info| blk: {
            for (info.offsets, 0..) |offset, i| parse_cache.offsets[i] = offset;
            break :blk info.opt.view(response_packet);
        } else try edns_mod.parser.parseViewWithOffsets(response_packet, null, &parse_cache.offsets);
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
