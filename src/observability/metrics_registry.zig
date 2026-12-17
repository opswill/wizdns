// Process-wide atomic metrics collector attachment.

const std = @import("std");
const metrics_lib = @import("metrics.zig");

var collector_ptr: std.atomic.Value(?*metrics_lib.MetricsCollector) = .init(null);

pub fn metricsCollector() ?*metrics_lib.MetricsCollector {
    return collector_ptr.load(.acquire);
}

pub fn attachMetricsCollector(collector: *metrics_lib.MetricsCollector) void {
    collector_ptr.store(collector, .release);
}

pub fn clearMetricsCollector(collector: ?*metrics_lib.MetricsCollector) void {
    if (collector) |expected| {
        _ = collector_ptr.cmpxchgStrong(expected, null, .acq_rel, .acquire);
    } else {
        collector_ptr.store(null, .release);
    }
}
