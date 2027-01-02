// Commits the final answer for the selected route and records client metrics.

const std = @import("std");
const Layout = @import("../wire/dns/response_validation.zig").Layout;
const Dispatcher = @import("pipeline.zig").Dispatcher;
const OwnedQuery = @import("operation_state.zig").OwnedQuery;
const RefreshRequest = @import("refresh_queue.zig").RefreshRequest;
const epoch = @import("../cache/policy_epoch.zig");
const logger = @import("../observability/logger.zig");
const query_metrics = @import("metrics.zig");

const SCOPE = "query.response_commit";

pub fn accept(dispatcher: *const Dispatcher, body: []const u8, layout: ?Layout, rcode: u16, query: *const OwnedQuery, allow_store: bool, refresh: ?*RefreshRequest, request_id: []const u8, record_client_metrics: bool, listener_idx: ?usize) void {
    storeFinal(dispatcher, query, allow_store, body, layout, refresh, request_id);
    if (record_client_metrics) query_metrics.noteFinalResponseByIndex(listener_idx, body.len, rcode);
    query_metrics.logCompletion(request_id, query.name, query.qtype, "ok", query.target_name, body.len);
}

pub fn storeFinal(dispatcher: *const Dispatcher, query: *const OwnedQuery, allow_store: bool, body: []const u8, layout: ?Layout, refresh: ?*RefreshRequest, request_id: []const u8) void {
    if (!allow_store and refresh == null) return;
    const context = query.cache_context orelse return;
    if (epoch.current() != query.policy_epoch) return;
    const store = dispatcher.cache orelse return;
    const key = if (refresh) |request| request.cache_key else context.encode(query.packet, query.qtype, query.listener_name, query.target_name, query.matched_rule_index) catch unreachable;
    const stored = store.store(key, body, query.qtype, .{
        .allow_store = allow_store,
        .policy_epoch = query.policy_epoch,
        .expected_generation = if (refresh) |req| req.generation else null,
        .layout = layout,
    }) catch |err| {
        if (err == error.Superseded) return;
        if (refresh) |req| req.outcome = .failed;
        logger.warnWithId(SCOPE, request_id, "缓存写入失败: error={s}", .{@errorName(err)});
        return;
    };
    if (refresh) |req| req.outcome = if (stored) .stored else .uncacheable;
}
