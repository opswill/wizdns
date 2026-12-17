// query/metrics.zig - 查询流水线 metrics 与完成日志

const metrics_registry = @import("../observability/metrics_registry.zig");
const logger = @import("../observability/logger.zig");

const SCOPE = "query.metrics";

pub fn noteFinalResponse(listener_name: ?[]const u8, response_size: usize, effective_rcode: u16) void {
    if (metrics_registry.metricsCollector()) |collector| {
        collector.observeResponseSize(response_size);
        collector.noteFinalResponse(listener_name, effective_rcode);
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
