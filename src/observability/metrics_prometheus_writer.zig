// src/observability/metrics_prometheus_writer.zig - Prometheus metrics writer primitives

const std = @import("std");
const metrics = @import("metrics.zig");

pub const PromLabel = struct {
    name: []const u8,
    value: []const u8,
};

pub fn writePromHeader(writer: anytype, comptime metric_name: []const u8, comptime help: []const u8, comptime kind: []const u8) !void {
    try writer.writeAll("# HELP " ++ metric_name ++ " " ++ help ++ "\n# TYPE " ++ metric_name ++ " " ++ kind ++ "\n");
}

pub fn writePromLabelString(writer: anytype, value: []const u8) !void {
    var clean_start: usize = 0;
    for (value, 0..) |ch, idx| {
        const escaped: ?[]const u8 = switch (ch) {
            '\\' => "\\\\",
            '"' => "\\\"",
            '\n' => "\\n",
            else => null,
        };
        if (escaped) |rep| {
            if (idx > clean_start) try writer.writeAll(value[clean_start..idx]);
            try writer.writeAll(rep);
            clean_start = idx + 1;
        }
    }
    if (clean_start < value.len) try writer.writeAll(value[clean_start..]);
}

pub fn writePromLabels(writer: anytype, labels: []const PromLabel) !void {
    for (labels, 0..) |label, idx| {
        if (idx != 0) try writer.writeAll(",");
        try writer.writeAll(label.name);
        try writer.writeAll("=\"");
        try writePromLabelString(writer, label.value);
        try writer.writeAll("\"");
    }
}

pub fn writePromMetricPrefix(writer: anytype, metric_name: []const u8, labels: []const PromLabel) !void {
    try writer.writeAll(metric_name);
    if (labels.len != 0) {
        try writer.writeAll("{");
        try writePromLabels(writer, labels);
        try writer.writeAll("}");
    }
    try writer.writeAll(" ");
}

pub fn writePromMetric(writer: anytype, metric_name: []const u8, labels: []const PromLabel, comptime value_fmt: []const u8, args: anytype) !void {
    try writePromMetricPrefix(writer, metric_name, labels);
    try writer.print(value_fmt, args);
    try writer.writeAll("\n");
}

pub fn writePromMetricWithSuffix(writer: anytype, metric_name: []const u8, suffix: []const u8, labels: []const PromLabel, comptime value_fmt: []const u8, args: anytype) !void {
    try writer.writeAll(metric_name);
    try writer.writeAll(suffix);
    if (labels.len != 0) {
        try writer.writeAll("{");
        try writePromLabels(writer, labels);
        try writer.writeAll("}");
    }
    try writer.writeAll(" ");
    try writer.print(value_fmt, args);
    try writer.writeAll("\n");
}

pub fn writePromHistogramBucketPrefix(writer: anytype, metric_name: []const u8, labels: []const PromLabel, le: []const u8) !void {
    try writer.writeAll(metric_name);
    try writer.writeAll("_bucket{");
    if (labels.len != 0) {
        try writePromLabels(writer, labels);
        try writer.writeAll(",");
    }
    try writer.writeAll("le=\"");
    try writePromLabelString(writer, le);
    try writer.writeAll("\"} ");
}

pub fn writeDurationHistogram(writer: anytype, metric_name: []const u8, snapshot: metrics.DurationHistogramSnapshot, extra_labels: []const PromLabel) !void {
    var cumulative: u64 = 0;
    for (snapshot.counts, 0..) |count, idx| {
        cumulative += count;
        if (metrics.durationBucketUpperBoundMs(idx)) |upper| {
            var le_buf: [32]u8 = undefined;
            const le = try std.mem.print(&le_buf, "{d}.{d:0>3}", .{ upper / 1000, upper % 1000 });
            try writePromHistogramBucketPrefix(writer, metric_name, extra_labels, le);
            try writer.print("{d}\n", .{cumulative});
        } else {
            try writePromHistogramBucketPrefix(writer, metric_name, extra_labels, "+Inf");
            try writer.print("{d}\n", .{cumulative});
        }
    }

    const seconds_sum = @as(f64, @floatFromInt(snapshot.sum_ns)) / @as(f64, @floatFromInt(std.time.ns_per_s));
    try writePromMetricWithSuffix(writer, metric_name, "_sum", extra_labels, "{d:.6}", .{seconds_sum});
    try writePromMetricWithSuffix(writer, metric_name, "_count", extra_labels, "{d}", .{cumulative});
}

pub fn writeSizeHistogram(writer: anytype, metric_name: []const u8, snapshot: metrics.SizeHistogramSnapshot, extra_labels: []const PromLabel) !void {
    var cumulative: u64 = 0;
    for (snapshot.counts, 0..) |count, idx| {
        cumulative += count;
        if (metrics.sizeBucketUpperBoundBytes(idx)) |upper| {
            var le_buf: [32]u8 = undefined;
            const le = try std.mem.print(&le_buf, "{d}", .{upper});
            try writePromHistogramBucketPrefix(writer, metric_name, extra_labels, le);
            try writer.print("{d}\n", .{cumulative});
        } else {
            try writePromHistogramBucketPrefix(writer, metric_name, extra_labels, "+Inf");
            try writer.print("{d}\n", .{cumulative});
        }
    }
    try writePromMetricWithSuffix(writer, metric_name, "_sum", extra_labels, "{d}", .{snapshot.sum_bytes});
    try writePromMetricWithSuffix(writer, metric_name, "_count", extra_labels, "{d}", .{cumulative});
}
