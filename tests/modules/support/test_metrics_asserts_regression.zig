// Metrics assertions identify complete names instead of accepting unrelated prefix matches.
const std = @import("std");
const metrics = @import("../../support/asserts/metrics_asserts.zig");

test "support: metric name matching isolates suffixes labels and absent samples" {
    const body =
        \\# TYPE requests_total counter
        \\requests_total_failed{listener="udp"} 99
        \\requests_total{listener="tcp"} 4
        \\requests_total{listener="udp"} 7
        \\requests_total
    ;
    try std.testing.expectEqual(@as(?u64, 7), metrics.findPrometheusMetricValue(body, "requests_total", "listener=\"udp\""));
    try std.testing.expectEqual(@as(?u64, 4), metrics.findPrometheusMetricValue(body, "requests_total", null));
    try std.testing.expectEqual(@as(?u64, null), metrics.findPrometheusMetricValue(body, "requests", null));
    try std.testing.expectEqual(@as(?u64, null), metrics.findPrometheusMetricValue("requests_total_failed 99\nrequests_total\n", "requests_total", null));
    try std.testing.expectEqual(@as(?u64, 3), metrics.findPrometheusMetricValue("requests_total 3\n", "requests_total", null));
    try std.testing.expectEqual(@as(?u64, 5), metrics.findPrometheusMetricValue("requests_total\t5\n", "requests_total", null));
    try std.testing.expectEqual(@as(?u64, 8), metrics.findPrometheusMetricValue("requests_total{listener=\"udp main\"}\t8\n", "requests_total", "listener=\"udp main\""));
}

test "support: metrics labels match complete tokens across quoting and escapes" {
    const Case = struct { body: []const u8, label: []const u8, value: ?u64 };
    for ([_]Case{
        .{ .body = "requests_total{other_listener=\"udp\"} 99\nrequests_total{listener=\"udp\"} 7\n", .label = "listener=\"udp\"", .value = 7 },
        .{ .body = "requests_total{other_listener=\"udp\"} 99\n", .label = "listener=\"udp\"", .value = null },
        .{ .body = "requests_total{listener=\"udp-main\"} 99\n", .label = "listener=\"udp\"", .value = null },
        .{ .body = "requests_total{region=\"local\",listener=\"udp\"} 7\n", .label = "listener=\"udp\"", .value = 7 },
        .{ .body = "requests_total{listener=\"udp\",region=\"local\"} 7\n", .label = "listener=\"udp\"", .value = 7 },
        .{ .body = "requests_total{note=\"comma,}\",listener=\"udp\"} 7\n", .label = "listener=\"udp\"", .value = 7 },
        .{ .body = "requests_total{listener=\"udp,main\"} 7\n", .label = "listener=\"udp,main\"", .value = 7 },
        .{ .body = "requests_total{listener=\"udp\\\"main\"} 7\n", .label = "listener=\"udp\\\"main\"", .value = 7 },
        .{ .body = "requests_total{listener=\"udp\\\\main\"} 7\n", .label = "listener=\"udp\\\\main\"", .value = 7 },
        .{ .body = "requests_total 99\n", .label = "listener=\"udp\"", .value = null },
        .{ .body = "requests_total{listener=\"udp\",other=\"unterminated} 99\n", .label = "listener=\"udp\"", .value = null },
        .{ .body = "requests_total{listener=\"udp\"}suffix 99\n", .label = "listener=\"udp\"", .value = null },
    }) |case| {
        try std.testing.expectEqual(case.value, metrics.findPrometheusMetricValue(case.body, "requests_total", case.label));
    }
}

test "support: integer samples reject trailing fields instead of reading a timestamp as the value" {
    try std.testing.expectEqual(@as(?u64, null), metrics.findPrometheusMetricValue("requests_total 7 1700000000\n", "requests_total", null));
    try std.testing.expectEqual(@as(?u64, null), metrics.findPrometheusMetricValue("requests_total{listener=\"udp\"} 7 extra\n", "requests_total", "listener=\"udp\""));
}
