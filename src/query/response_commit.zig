// query/response_commit.zig - final response cache writes and completion metrics

const Dispatcher = @import("pipeline.zig").Dispatcher;
const cache_write = @import("cache_write.zig");
const query_metrics = @import("metrics.zig");

pub const WriteMode = enum {
    automatic,
    response_only,
};

pub const Context = struct {
    listener_name: ?[]const u8,
    actual_qtype: u16,
    response_cache_key: ?[]const u8,
    target_upstream_name: []const u8,
    packet_cache_key: ?[]const u8,
    policy_epoch: u64,
    request_id: []const u8,
    original_name: []const u8,
    original_qtype: u16,
    write_mode: WriteMode,
};

pub fn accept(dispatcher: *const Dispatcher, response_body: []const u8, effective_rcode: u16, ctx: Context, record_client_metrics: bool) void {
    cacheOnly(dispatcher, response_body, ctx);
    if (record_client_metrics) query_metrics.noteFinalResponse(ctx.listener_name, response_body.len, effective_rcode);
    query_metrics.logCompletion(ctx.request_id, ctx.original_name, ctx.original_qtype, "ok", ctx.target_upstream_name, response_body.len);
}

pub fn cacheOnly(dispatcher: *const Dispatcher, response_body: []const u8, ctx: Context) void {
    if (ctx.write_mode == .automatic) {
        if (dispatcher.packet_cache) |packet_cache| {
            if (ctx.packet_cache_key) |key| {
                const stored = cache_write.packet(packet_cache, key, ctx.original_qtype, response_body, ctx.policy_epoch, ctx.request_id);
                // When Packet Cache varies by client source IP, still populate Response Cache
                // so requests from other source IPs can reuse the upstream answer.
                if (stored and !dispatcher.variesBySource()) return;
            }
        }
    }

    if (dispatcher.response_cache) |cache| {
        if (ctx.response_cache_key) |key| _ = cache_write.responseWithKey(cache, key, ctx.actual_qtype, response_body, ctx.policy_epoch, ctx.request_id);
    }
}
