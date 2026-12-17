// Manual benchmarks use the normal supervised test process and selected product.
const std = @import("std");
const rules = @import("rules.zig");
const core = @import("core.zig");
const network = @import("network.zig");

const plan = @import("plan.zig");
pub const Suite = plan.Suite;

pub const Report = struct {
    file: std.Io.File,
    offset: u64,
    samples: usize,

    pub fn append(self: *Report, result: anytype) !void {
        var line = std.Io.Writer.Allocating.init(std.testing.allocator);
        defer line.deinit();
        try std.json.Stringify.value(result, .{}, &line.writer);
        try line.writer.writeByte('\n');
        const row = line.written();
        try self.file.writePositionalAll(std.testing.io, row, self.offset);
        self.offset += row.len;
    }
};

pub fn progress(comptime format: []const u8, args: anytype) !void {
    var out = std.Io.File.stdout().writerStreaming(std.testing.io, &.{});
    try out.interface.print(format, args);
}

fn positive(name: []const u8) !usize {
    const value = try std.testing.environ.getAlloc(std.testing.allocator, name);
    defer std.testing.allocator.free(value);
    const count = try std.fmt.parseInt(usize, value, 10);
    if (count == 0) return error.InvalidBenchmarkCount;
    return count;
}

test "benchmark: local module and protocol measurements" {
    const a = std.testing.allocator;
    const name = try std.testing.environ.getAlloc(a, "WIZDNS_BENCH_SUITE");
    defer a.free(name);
    const suite = std.meta.stringToEnum(Suite, name) orelse return error.InvalidBenchmarkSuite;
    const path = try std.testing.environ.getAlloc(a, "WIZDNS_BENCH_OUTPUT");
    defer a.free(path);
    const file = try std.Io.Dir.cwd().openFile(std.testing.io, path, .{ .mode = .write_only });
    defer file.close(std.testing.io);
    var report = Report{ .file = file, .offset = (try file.stat(std.testing.io)).size, .samples = try positive("WIZDNS_BENCH_SAMPLES") };
    const queries = try positive("WIZDNS_BENCH_QUERIES");
    const window = try positive("WIZDNS_BENCH_INFLIGHT");
    const cases = try plan.create(a, suite, queries, window);
    defer a.free(cases);
    const include_core = suite == .quick or suite == .core or suite == .all;
    const include_rules = suite == .rules or suite == .all;
    try report.append(.{ .plan = .{
        .network = cases,
        .warmup = plan.warmup,
        .tasks = if (include_core) std.meta.tags(core.Task) else &[_]core.Task{},
        .rules = if (include_rules) std.meta.tags(rules.Scale) else &[_]rules.Scale{},
    } });
    try progress("\n", .{});
    try network.run(&report, cases);
    if (include_core) try core.run(&report);
    if (include_rules) try rules.run(&report);
    // The report checks every planned sample. A runner failure dumps all fixture logs.
}
