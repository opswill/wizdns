// query/response_commit.zig - final response cache writes and completion metrics

const cache_write = @import("cache_write.zig");
const query_metrics = @import("metrics.zig");

pub const WriteMode = enum {
    automatic,
    response_only,
};

pub const Context = struct {
    listener_name: ?[]const u8,
    actual_query_packet: []const u8,
    actual_qtype: u16,
    actual_qclass: u16,
    target_upstream_name: []const u8,
    matched_rule_index: ?usize,
    packet_cache_key: ?[]const u8,
    transport_profile: @import("cache_key.zig").TransportProfile,
    policy_epoch: u64,
    normalized_qname: ?[]const u8,
    request_id: []const u8,
    original_name: []const u8,
    original_qtype: u16,
    write_mode: WriteMode,
};

pub fn accept(dispatcher: anytype, response_body: []const u8, effective_rcode: u16, ctx: Context, record_client_metrics: bool) void {
    cacheOnly(dispatcher, response_body, ctx);
    if (record_client_metrics) query_metrics.noteFinalResponse(ctx.listener_name, response_body.len, effective_rcode);
    query_metrics.logCompletion(ctx.request_id, ctx.original_name, ctx.original_qtype, "ok", ctx.target_upstream_name, response_body.len);
}

pub fn cacheOnly(dispatcher: anytype, response_body: []const u8, ctx: Context) void {
    const DispatcherType = switch (@typeInfo(@TypeOf(dispatcher))) {
        .pointer => |p| p.child,
        else => @TypeOf(dispatcher),
    };
    const vary_by_source = if (@hasField(DispatcherType, "packet_variation"))
        dispatcher.packet_variation.vary_by_source
    else
        false;
    if (ctx.write_mode == .automatic) {
        if (dispatcher.packet_cache) |packet_cache| {
            if (ctx.packet_cache_key) |key| {
                const stored = cache_write.packet(packet_cache, key, ctx.original_qtype, response_body, ctx.policy_epoch, ctx.request_id);
                // When Packet Cache varies by client source IP, still populate Response Cache
                // so requests from other source IPs can reuse the upstream answer.
                if (stored and !vary_by_source) return;
            }
        }
    }

    if (dispatcher.response_cache) |cache| {
        _ = cache_write.response(cache, .{
            .listener_name = ctx.listener_name,
            .query_packet = ctx.actual_query_packet,
            .normalized_qname = ctx.normalized_qname,
            .qtype = ctx.actual_qtype,
            .qclass = ctx.actual_qclass,
            .upstream_name = ctx.target_upstream_name,
            .matched_rule_index = ctx.matched_rule_index,
            .transport_profile = ctx.transport_profile,
        }, response_body, ctx.policy_epoch, ctx.request_id);
    }
}
