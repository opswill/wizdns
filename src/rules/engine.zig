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
const regex_store_mod = @import("regex_store.zig");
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
    regex_store: regex_store_mod.RegexStore,

    pub fn init(
        rules: []const types.Rule,
        resource_manager: ?*ResourceManager,
        allocator: std.mem.Allocator,
    ) !RuleEngine {
        var regex_store = try regex_store_mod.RegexStore.build(allocator, rules);
        errdefer regex_store.deinit();
        const request_index = try request_index_mod.RequestIndex.build(allocator, rules);

        const engine = RuleEngine{
            .rules = rules,
            .resource_manager = resource_manager,
            .allocator = allocator,
            .request_index = request_index,
            .regex_store = regex_store,
        };
        logger.info(SCOPE, "规则引擎已初始化: rules={d}", .{rules.len});
        return engine;
    }

    pub fn deinit(self: *RuleEngine) void {
        self.request_index.deinit();
        self.regex_store.deinit();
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
        const request_id = context.request_id;
        const result_allocator = context.result_allocator orelse self.allocator;

        if (self.rules.len == 0) {
            rules_log.debugWithOptionalId(SCOPE, request_id, "未配置规则: action=use_default_upstream", .{});
            return .{ .action = .{ .forward = .{ .default = {} } } };
        }

        metrics_observe.noteRuleEvaluation(.request);

        var match_context = context.*;
        match_context.regex_store = &self.regex_store;

        const start_idx = start_index orelse 0;
        if (start_idx >= self.rules.len) {
            rules_log.debugWithOptionalId(SCOPE, request_id, "起始规则索引越界: action=use_default_upstream", .{});
            return .{ .action = .{ .forward = .{ .default = {} } } };
        }

        var candidates = self.request_index.candidates(context, start_idx);
        while (candidates.next()) |candidate| {
            const rule = &self.rules[candidate.rule_index];
            const request_rules = rule.request orelse continue;
            if (candidate.step_index >= request_rules.len) continue;
            const request_rule = &request_rules[candidate.step_index];

            const matched = try request_match.evaluateRequestMatch(
                &request_rule.match,
                &match_context,
                result_allocator,
            );

            if (matched) {
                metrics_observe.noteRuleMatched(.request, candidate.rule_index);
                rules_log.debugWithOptionalId(SCOPE, request_id, "请求匹配规则: rule={s} rule_index={d} step_index={d}", .{ rule.name, candidate.rule_index + 1, candidate.step_index + 1 });

                const outcome = try request_actions.process(result_allocator, self.resource_manager, request_rule.actions, context);

                if (outcome.continue_rule) {
                    candidates.skipRule(candidate.rule_index);
                    continue;
                }

                if (outcome.action) |action| {
                    return .{
                        .action = action,
                        .modified_packet = outcome.modified_packet,
                        .matched_rule_index = candidate.rule_index,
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
        if (idx >= self.rules.len) return .{};
        const rule = &self.rules[idx];
        const steps = rule.response orelse return .{};

        const opt = try edns_mod.parseEdnsFromPacket(response_packet, result_allocator);
        defer if (opt) |view| view.deinitView(result_allocator);
        const context = response_match.ResponseMatchContext{
            .request_id = request_id,
            .resource_manager = self.resource_manager,
            .regex_store = &self.regex_store,
            .response_packet = response_packet,
            .response_header = response_header,
            .response_edns = opt,
        };

        metrics_observe.noteRuleEvaluation(.response);
        var parse_cache = packet.response_sections.Cache.init(result_allocator);
        defer parse_cache.deinit();
        for (steps, 0..) |*step, step_idx| {
            if (!try response_match.evaluateResponseMatchWithCache(&step.match, &context, result_allocator, &parse_cache)) continue;
            metrics_observe.noteRuleMatched(.response, idx);
            rules_log.debugWithOptionalId(SCOPE, request_id, "响应匹配规则: rule={s} step_index={d}", .{ rule.name, step_idx + 1 });
            return response_actions.process(result_allocator, step.actions, &context, original_query_packet, idx);
        }

        metrics_observe.noteRuleNoMatch(.response);
        return .{};
    }
};
