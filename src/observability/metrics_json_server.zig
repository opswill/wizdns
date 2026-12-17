// src/observability/metrics_json_server.zig - JSON server/process section

const metrics = @import("metrics.zig");
const json_writer = @import("metrics_json_writer.zig");

const writeJsonString = json_writer.writeJsonString;
const bytesToMiB = json_writer.bytesToMiB;

pub fn writeServerJson(snapshot: metrics.MetricsSnapshot, writer: anytype) !void {
    var uptime_buf: [32]u8 = undefined;
    const uptime_text = try json_writer.formatUptimeCompact(&uptime_buf, snapshot.server.uptime_seconds);

    try writer.writeAll("\"server\":{");
    try writer.print("\"instance_id\":\"{s}\",", .{@import("std").fmt.bytesToHex(snapshot.server.instance_id, .lower)});
    try writer.writeAll("\"version\":");
    try writeJsonString(writer, snapshot.server.version);
    try writer.print(",\"zig_version\":\"{d}.{d}.{d}\",\"os\":", .{ snapshot.server.zig_version_major, snapshot.server.zig_version_minor, snapshot.server.zig_version_patch });
    try writeJsonString(writer, snapshot.server.os);
    try writer.writeAll(",\"arch\":");
    try writeJsonString(writer, snapshot.server.arch);
    try writer.writeAll(",\"uptime\":");
    try writeJsonString(writer, uptime_text);
    try writer.print(",\"memory_rss_mb\":{d:.3},\"memory_peak_rss_mb\":{d:.3},\"memory_virtual_mb\":{d:.3},\"open_fds\":{d},\"fd_soft_limit\":{d},\"fd_hard_limit\":{d},\"fd_utilization_percent\":{d:.2},\"threads\":{d},\"socket_fd_quota_exceeded_total\":{d},\"socket_system_fd_quota_exceeded_total\":{d},\"socket_buffer_exhausted_total\":{d},\"socket_reuseport_enabled_total\":{d},\"socket_reuseport_unsupported_total\":{d},\"socket_reuseport_failed_total\":{d},\"cpu_user_seconds\":{d:.6},\"cpu_system_seconds\":{d:.6},\"cpu_usage_percent_30s\":{d:.4}", .{
        bytesToMiB(snapshot.process.resident_memory_bytes),
        bytesToMiB(snapshot.process.peak_resident_memory_bytes),
        bytesToMiB(snapshot.process.virtual_memory_bytes),
        snapshot.process.open_fd_count,
        snapshot.process.fd_soft_limit,
        snapshot.process.fd_hard_limit,
        @as(f64, @floatFromInt(snapshot.process.fd_pressure_x10000)) / 100.0,
        snapshot.process.thread_count,
        snapshot.process.socket_process_fd_quota_exceeded_total,
        snapshot.process.socket_system_fd_quota_exceeded_total,
        snapshot.process.socket_resource_exhausted_total,
        snapshot.process.socket_reuseport_enabled_total,
        snapshot.process.socket_reuseport_unsupported_total,
        snapshot.process.socket_reuseport_failed_total,
        snapshot.process.cpu_user_seconds_total,
        snapshot.process.cpu_system_seconds_total,
        snapshot.process.cpu_usage_percent_30s,
    });
    try writer.writeAll("}");
}
