// Query pipeline metrics.

const metrics_registry = @import("../observability/metrics_registry.zig");
const logger = @import("../observability/logger.zig");

const SCOPE = "query.metrics";

pub fn noteFinalResponseByIndex(listener_idx: ?usize, response_size: usize, effective_rcode: u16) void {
    if (metrics_registry.metricsCollector()) |collector| {
        collector.observeResponseSize(response_size);
        collector.noteFinalResponseByIndex(listener_idx, effective_rcode);
    }
}

pub fn logCompletion(
    request_id: []const u8,
    domain: []const u8,
    qtype: u16,
    result_label: []const u8,
    upstream_name: []const u8,
    response_size: usize,
) void {
    logger.debugWithId(SCOPE, request_id, "查询完成: domain={s} qtype={d} result={s} upstream={s} size={d}bytes", .{
        domain,
        qtype,
        result_label,
        upstream_name,
        response_size,
    });
}
