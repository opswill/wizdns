// Calibrate in-process operations and keep setup, warmup and serialization out of samples.
const std = @import("std");
const time = @import("wizdns").platform.compat.time;
const bench = @import("main.zig");

noinline fn batch(comptime perform: anytype, comptime task: anytype, ctx: anytype, n: usize) !u64 {
    const begin = time.monotonicNs();
    for (0..n) |i| {
        std.mem.doNotOptimizeAway(i);
        try perform(task, ctx, i);
    }
    return time.monotonicNs() - begin;
}

pub fn timed(comptime perform: anytype, comptime suite: []const u8, comptime unit: []const u8, report: *bench.Report, module: []const u8, comptime task: anytype, ctx: anytype) !void {
    const failure = struct {
        fn record(out: *bench.Report, name: []const u8, sample: usize, phase: []const u8, err: anyerror) !void {
            try out.append(.{ .suite = suite, .module = name, .workload = @tagName(task), .sample = sample, .unit = unit, .status = "failed", .phase = phase, .failure = @errorName(err) });
        }
    };
    var n: usize = 1;
    while (true) {
        const duration = batch(perform, task, ctx, n) catch |err| {
            for (0..report.samples) |sample| try failure.record(report, module, sample, "calibration", err);
            return;
        };
        if (duration >= std.time.ns_per_ms or n >= 65536) break;
        n *= 2;
    }
    samples: for (0..report.samples) |sample| {
        var elapsed: u64 = 0;
        var count: usize = 0;
        while (elapsed < 20 * std.time.ns_per_ms) {
            elapsed += batch(perform, task, ctx, n) catch |err| {
                try failure.record(report, module, sample, "measured", err);
                continue :samples;
            };
            count += n;
        }
        try report.append(.{ .suite = suite, .unit = unit, .module = module, .workload = @tagName(task), .sample = sample, .operations = count, .elapsed_ns = elapsed, .status = "complete" });
    }
}
