// rules/engine.zig - 规则引擎（核心评估流程）
const std = @import("std");
const types = @import("../config/mod.zig").types;
const request_match = @import("request_match.zig");
const response_match = @import("response_match.zig");
const rules_log = @import("logging.zig");
const action_mod = @import("action.zig");
const eval_types = @import("eval_types.zig");
const metrics_observe = @import("metrics_observe.zig");
const reply_mod = @import("reply.zig");
const request_actions = @import("request_actions.zig");
const request_index_mod = @import("request_index.zig");
const regex_store_mod = @import("regex_store.zig");
const logger = @import("../observability/logger.zig");
const packet = @import("../wire/dns/mod.zig");
const edns_mod = @import("../wire/dns/edns/mod.zig");
const ResourceManager = @import("../resources/mod.zig").ResourceManager;

const SCOPE = "rules.engine";

/// 规则引擎 - 管理规则评估和执行
pub const RuleEngine = struct {
    rules: []const types.Rule,
    resource_manager: ?*ResourceManager, // 资源管理器（可选）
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
        var request_index = try request_index_mod.RequestIndex.build(allocator, rules);
        errdefer request_index.deinit();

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

    /// 从指定规则索引开始评估请求阶段规则（用于 continue 跳转）
    pub fn evaluateRequestFromIndex(
        self: *RuleEngine,
        context: *const request_match.RequestMatchContext,
        start_index: ?usize,
    ) !RequestEvalResult {
        const request_id = context.request_id;
        const result_allocator = context.result_allocator orelse self.allocator;

        // 如果没有规则，直接使用默认上游
        if (self.rules.len == 0) {
            rules_log.debugWithOptionalId(SCOPE, request_id, "未配置规则: action=use_default_upstream", .{});
            return .{ .action = .{ .forward = .{ .default = {} } } };
        }

        metrics_observe.noteRuleEvaluation(.request);

        var match_context = context.*;
        match_context.regex_store = &self.regex_store;

        const start_idx = start_index orelse 0;
        if (start_idx >= self.rules.len) {
            // 起始索引越界：不会产生 modify 包，直接走默认上游
            rules_log.debugWithOptionalId(SCOPE, request_id, "起始规则索引越界: action=use_default_upstream", .{});
            return .{ .action = .{ .forward = .{ .default = {} } } };
        }

        var candidates = self.request_index.candidates(context, start_idx);
        while (candidates.next()) |candidate| {
            const rule = &self.rules[candidate.rule_index];
            const request_rules = rule.request orelse continue;
            if (candidate.step_index >= request_rules.len) continue;
            const request_rule = &request_rules[candidate.step_index];

            // Evaluate match predicate using the request-scoped result allocator.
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
                    // 请求动作已丢弃本规则的修改，后续规则继续匹配原始请求和累积 mark。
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

        // 没有匹配的规则，使用默认上游
        if (request_id) |rid| {
            logger.debugWithId(SCOPE, rid, "请求未匹配规则: action=use_default_upstream", .{});
        } else {
            logger.debug(SCOPE, "请求未匹配规则: action=use_default_upstream", .{});
        }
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
    ) !ResponseEvalResult {
        if (self.rules.len == 0) {
            return .{ .action = null, .modified_packet = null };
        }

        // Rule binding: evaluate only the response rules of the rule matched in the request phase.
        const idx = rule_index orelse return .{ .action = null, .modified_packet = null };
        if (idx >= self.rules.len) return .{ .action = null, .modified_packet = null };

        const current_rule = &self.rules[idx];
        const response_rules = current_rule.response orelse return .{ .action = null, .modified_packet = null };

        const current_packet = response_packet;
        const current_header = response_header;
        var current_edns_opt = try edns_mod.parseEdnsFromPacket(response_packet, result_allocator);
        defer if (current_edns_opt) |*opt| opt.deinitView(result_allocator);

        var context = response_match.ResponseMatchContext{
            .request_id = request_id,
            .resource_manager = self.resource_manager,
            .regex_store = &self.regex_store,
            .response_packet = current_packet,
            .response_header = current_header,
            .response_edns = current_edns_opt,
        };

        const result = try self.evaluateResponseRules(
            response_rules,
            &context,
            idx,
            current_rule.name,
            current_packet,
            original_query_packet,
            current_edns_opt,
            result_allocator,
        );

        if (result.continue_rule) {
            return .{ .action = null, .modified_packet = null, .continue_from_index = idx + 1, .continue_mark = result.continue_mark };
        }

        if (result.action != null) {
            std.debug.assert(result.modified_packet == null);
            return .{ .action = result.action, .modified_packet = null };
        }
        if (result.modified_packet) |final_modified| {
            return .{ .action = null, .modified_packet = final_modified, .effective_rcode = result.effective_rcode };
        }

        return .{ .action = null, .modified_packet = null };
    }

    const ResponseEvalResult = eval_types.ResponseEvalResult;

    /// Evaluates response-phase rules for the matched request rule.
    fn evaluateResponseRules(
        self: *const RuleEngine,
        response_rules: []const types.ResponseRule,
        context: *response_match.ResponseMatchContext,
        rule_index: ?usize,
        rule_name: []const u8,
        response_packet: []const u8,
        original_query_packet: ?[]const u8,
        response_edns: ?edns_mod.EdnsOpt,
        result_allocator: std.mem.Allocator,
    ) !ResponseEvalResult {
        const request_id = context.request_id;
        metrics_observe.noteRuleEvaluation(.response);
        var modified_packet: ?[]u8 = null;
        errdefer if (modified_packet) |pkt| result_allocator.free(pkt);
        var current_packet = response_packet;
        var current_edns_opt = response_edns;
        var modified_effective_rcode: ?u16 = null;
        var parse_cache = packet.response_sections.Cache.init(result_allocator);
        defer parse_cache.deinit();

        // 在响应阶段的 modify 过程中，会重新 parse EDNS；需要释放旧的解析结果。
        var owned_parsed_edns: ?edns_mod.EdnsOpt = null;
        defer if (owned_parsed_edns) |*opt| opt.deinitView(result_allocator);

        for (response_rules, 0..) |*resp_rule, step_idx| {
            // 评估 match 条件
            const matched = try response_match.evaluateResponseMatchWithCache(
                &resp_rule.match,
                context,
                result_allocator,
                &parse_cache,
            );

            if (matched) {
                metrics_observe.noteRuleMatched(.response, rule_index);
                if (request_id) |rid| {
                    logger.debugWithId(SCOPE, rid, "响应匹配规则: rule={s} step_index={d}", .{ rule_name, step_idx + 1 });
                } else {
                    logger.debug(SCOPE, "响应匹配规则: rule={s} step_index={d}", .{ rule_name, step_idx + 1 });
                }

                // 处理 actions（可能包含 modify）
                for (resp_rule.actions) |action| {
                    switch (action) {
                        .modify => |modify_action| {
                            // 执行 modify action
                            var modify_context = action_mod.ModifyContext{
                                .dns_packet = current_packet,
                                .edns_opt = current_edns_opt,
                                .allocator = result_allocator,
                                .request_id = request_id orelse "",
                            };

                            const new_packet = try action_mod.executeModifyAction(&modify_action, &modify_context);
                            if (new_packet) |pkt| {
                                const parsed_edns = edns_mod.parseEdnsFromPacket(pkt, result_allocator) catch |err| {
                                    result_allocator.free(pkt);
                                    return err;
                                };
                                if (owned_parsed_edns) |*opt| opt.deinitView(result_allocator);
                                // 释放旧的修改包（如果有）
                                if (modified_packet) |old| {
                                    result_allocator.free(old);
                                }
                                modified_packet = pkt;
                                current_packet = pkt;

                                // 重新解析 EDNS（以便后续 modify 能基于最新状态）
                                owned_parsed_edns = parsed_edns;
                                current_edns_opt = owned_parsed_edns;
                                metrics_observe.noteAction(.modify);

                                // 更新上下文，确保后续匹配基于最新响应
                                context.response_packet = current_packet;
                                context.response_header = packet.parseHeader(pkt) catch |err| {
                                    if (request_id) |rid| {
                                        logger.errWithId(SCOPE, rid, "响应头解析失败: error={any}", .{err});
                                    } else {
                                        logger.err(SCOPE, "响应头解析失败: error={any}", .{err});
                                    }
                                    return err;
                                };
                                context.response_edns = current_edns_opt;
                                modified_effective_rcode = (@as(u16, if (current_edns_opt) |opt| opt.extended_rcode else 0) << 4) | context.response_header.?.rcode;

                                // 共享解析缓存仍指向旧响应包，必须在 modify 后清空并按新包重建。
                                parse_cache.reset();
                            }
                        },
                        .accept => {
                            // 接受响应（显式终止）
                            return .{ .action = null, .modified_packet = modified_packet, .effective_rcode = modified_effective_rcode };
                        },
                        .@"continue" => |cont| {
                            // 丢弃修改和当前响应，由 query 从下一条规则重新执行请求阶段。
                            if (modified_packet) |pkt| {
                                result_allocator.free(pkt);
                            }
                            metrics_observe.noteAction(.continue_kind);
                            return .{ .action = null, .continue_rule = true, .continue_mark = cont.mark, .modified_packet = null };
                        },
                        .reject => |rej| {
                            // 拒绝响应
                            if (rej.drop) |should_drop| {
                                if (should_drop) {
                                    if (modified_packet) |pkt| {
                                        result_allocator.free(pkt);
                                    }
                                    metrics_observe.noteAction(.drop);
                                    return .{ .action = .{ .reject_drop = {} }, .modified_packet = null };
                                }
                            }
                            if (rej.rcode) |rcode_str| {
                                const rcode = action_mod.parseRcode(rcode_str) catch |err| {
                                    if (request_id) |rid| {
                                        logger.errWithId(SCOPE, rid, "RCODE 解析失败: error={any}", .{err});
                                    } else {
                                        logger.err(SCOPE, "RCODE 解析失败: error={any}", .{err});
                                    }
                                    return err;
                                };
                                if (modified_packet) |pkt| {
                                    result_allocator.free(pkt);
                                }
                                metrics_observe.noteAction(.reject);
                                metrics_observe.noteRejectAction(rcode);
                                return .{ .action = .{ .reject_rcode = rcode }, .modified_packet = null };
                            }
                            return error.InvalidRejectAction;
                        },
                        .reply => |rep| {
                            // Build response-phase replies from the original client query packet when
                            // available so 0x20 QNAME casing and client RD flag are preserved.
                            const reply_base = original_query_packet orelse current_packet;
                            var qname_buf: [packet.name.MAX_WIRE_BYTES]u8 = undefined;
                            const qinfo = packet.parseQueryIntoBuffer(reply_base, &qname_buf) catch |err| {
                                if (request_id) |rid2| {
                                    logger.errWithId(SCOPE, rid2, "reply(响应阶段) 解析 Question 失败: error={any}", .{err});
                                } else {
                                    logger.err(SCOPE, "reply(响应阶段) 解析 Question 失败: error={any}", .{err});
                                }
                                return err;
                            };

                            const qtype = qinfo.qtype;

                            if (rep.resource) |res_name| {
                                switch (try reply_mod.buildFromResource(self.resource_manager, rep, res_name, qinfo.name, qtype, reply_base, request_id, result_allocator)) {
                                    .response => |response| {
                                        if (modified_packet) |pkt| result_allocator.free(pkt);
                                        metrics_observe.noteAction(.reply);
                                        return .{ .action = .{ .reply_response = response }, .modified_packet = null };
                                    },
                                    .nxdomain => {
                                        if (modified_packet) |pkt| result_allocator.free(pkt);
                                        metrics_observe.noteAction(.reject);
                                        metrics_observe.noteRejectAction(3);
                                        return .{ .action = .{ .reject_rcode = 3 }, .modified_packet = null };
                                    },
                                }
                            }

                            const response = reply_mod.buildFromSections(rep, reply_base, qtype, result_allocator) catch |err| {
                                rules_log.errWithOptionalId(SCOPE, request_id, "reply(响应阶段) 构建响应失败: error={any}", .{err});
                                return err;
                            };

                            if (modified_packet) |pkt| result_allocator.free(pkt);
                            metrics_observe.noteAction(.reply);
                            return .{ .action = .{ .reply_response = response }, .modified_packet = null };
                        },
                        .forward => {
                            // 响应阶段不支持 forward（应该被验证阶段拦截）
                            if (request_id) |rid| {
                                logger.errWithId(SCOPE, rid, "响应阶段不支持 forward action", .{});
                            } else {
                                logger.err(SCOPE, "响应阶段不支持 forward action", .{});
                            }
                            return error.InvalidActionForPhase;
                        },
                    }
                }

                // 如果执行到这里，说明没有终止 action 或 continue
                if (request_id) |rid| {
                    logger.errWithId(SCOPE, rid, "响应规则 actions 缺少终止动作", .{});
                } else {
                    logger.err(SCOPE, "响应规则 actions 缺少终止动作", .{});
                }
                return error.NoTerminatingAction;
            }
        }

        metrics_observe.noteRuleNoMatch(.response);
        return .{ .action = null, .modified_packet = modified_packet, .effective_rcode = modified_effective_rcode };
    }
};
