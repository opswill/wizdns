// Platform process metrics tests.

const std = @import("std");
const wizdns = @import("wizdns");
const probe = @import("../../support/platform/process_probe.zig");

const process = wizdns.platform.compat.process;

test "platform.process: parse proc status" {
    const status =
        \\Name:    wizdns
        \\VmSize:  131072 kB
        \\VmRSS:   4096 kB
        \\VmHWM:   8192 kB
        \\
    ;

    const parsed = try process.parseProcStatus(status);
    try std.testing.expectEqual(@as(u64, 131072 * 1024), parsed.virtual_bytes);
    try std.testing.expectEqual(@as(u64, 4096 * 1024), parsed.resident_bytes);
    try std.testing.expectEqual(@as(u64, 8192 * 1024), parsed.peak_resident_bytes);
}

test "platform.process: parse proc threads" {
    const status =
        \\Name:    wizdns
        \\Threads:        97
        \\
    ;

    const parsed = try process.parseProcThreads(status);
    try std.testing.expectEqual(@as(u64, 97), parsed.thread_count);
}

test "platform.process: parse proc stat with spaces in comm" {
    const stat = "1234 (wizdns worker) S 1 2 3 4 5 6 7 8 9 10 120 30 0 0 0 0 0\n";
    const parsed = try process.parseProcStatWithClockTicks(stat, 100);
    try std.testing.expectEqual(@as(u64, 120) * std.time.ns_per_s / 100, parsed.user_ns);
    try std.testing.expectEqual(@as(u64, 30) * std.time.ns_per_s / 100, parsed.system_ns);
}

test "platform.process: live process metrics are readable on supported platforms" {
    try std.testing.expect(process.logicalCpuCount() >= 1);

    if (probe.has_metrics) {
        const status = try process.readProcessStatus(std.testing.io);
        const mem = try status.memory;
        try std.testing.expect((try status.threads).thread_count > 0);
        // Windows reports private commit here; its working set also includes shared pages.
        if (probe.memory_counts_virtual_address_space) try std.testing.expect(mem.virtual_bytes >= mem.resident_bytes);
        try std.testing.expect(mem.resident_bytes > 0);
        try std.testing.expect(mem.peak_resident_bytes >= mem.resident_bytes);
        try std.testing.expect(mem.virtual_bytes > 0);

        const cpu = try process.readProcessCpu(std.testing.io);
        try std.testing.expect(cpu.totalNs() >= cpu.user_ns);
        try std.testing.expect(cpu.totalNs() >= cpu.system_ns);
    } else {
        try std.testing.expectError(error.UnsupportedPlatform, process.readProcessStatus(std.testing.io));
        try std.testing.expectError(error.UnsupportedPlatform, process.readProcessCpu(std.testing.io));
    }
}

test "platform.process: live process fd stats are readable on linux" {
    if (probe.has_fd_metrics) {
        const fd = try process.readProcessFd(std.testing.io);
        try std.testing.expect(fd.open_count > 0);
        try std.testing.expect(fd.soft_limit > 0);
        try std.testing.expect(fd.hard_limit >= fd.soft_limit);
    } else {
        try std.testing.expectError(error.UnsupportedPlatform, process.readProcessFd(std.testing.io));
    }
}

test "platform.process: macOS CPU includes live threads" {
    const before = try probe.cpuReference();
    const cpu = try process.readProcessCpu(std.testing.io);
    const after = try probe.cpuReference();
    try std.testing.expect(cpu.user_ns >= before.user_ns);
    try std.testing.expect(cpu.user_ns <= after.user_ns);
    try std.testing.expect(cpu.system_ns >= before.system_ns);
    try std.testing.expect(cpu.system_ns <= after.system_ns);
}

test "platform.process: CPU total preserves both full width counters" {
    const max = std.math.maxInt(u64);
    const cpu: process.ProcessCpuStats = .{ .user_ns = max, .system_ns = max };
    try std.testing.expectEqual(@as(u128, max) * 2, cpu.totalNs());
}

test "platform.process: CPU tick conversion rejects zero frequency and saturates" {
    const stat = "1234 (worker) S 1 2 3 4 5 6 7 8 9 10 18446744073709551615 18446744073709551615";
    try std.testing.expectError(error.InvalidClockFrequency, process.parseProcStatWithClockTicks(stat, 0));
    const cpu = try process.parseProcStatWithClockTicks(stat, 1);
    try std.testing.expectEqual(std.math.maxInt(u64), cpu.user_ns);
    try std.testing.expectEqual(std.math.maxInt(u64), cpu.system_ns);
    try std.testing.expectEqual(@as(u128, std.math.maxInt(u64)) * 2, cpu.totalNs());
}

test "platform.process: status requires complete numbers and memory units" {
    for ([_][]const u8{ "1", "1 MB", "1 kB extra", "1kB", "1_0 kB", "+1 kB", "-1 kB" }) |value| {
        const status = try std.testing.allocator.print("VmRSS: {s}\nVmHWM: 3 kB\nVmSize: 2 kB\n", .{value});
        defer std.testing.allocator.free(status);
        try std.testing.expectError(error.InvalidProcStatus, process.parseProcStatus(status));
        const peak_status = try std.testing.allocator.print("VmRSS: 1 kB\nVmHWM: {s}\nVmSize: 2 kB\n", .{value});
        defer std.testing.allocator.free(peak_status);
        try std.testing.expectError(error.InvalidProcStatus, process.parseProcStatus(peak_status));
    }
    for ([_][]const u8{ "3x", "3 extra", "3_0", "+3", "-3", "" }) |value| {
        const status = try std.testing.allocator.print("Threads: {s}\n", .{value});
        defer std.testing.allocator.free(status);
        try std.testing.expectError(error.InvalidProcStatus, process.parseProcThreads(status));
    }
    const memory = try process.parseProcStatus("VmRSS:\t0\tkB \r\nVmSize: 42 kB\nVmHWM: 1 kB\n");
    try std.testing.expectEqual(@as(u64, 0), memory.resident_bytes);
    try std.testing.expectEqual(@as(u64, 42 * 1024), memory.virtual_bytes);
    try std.testing.expectEqual(@as(u64, 1024), memory.peak_resident_bytes);
    try std.testing.expectEqual(@as(u64, 3), (try process.parseProcThreads("Threads:\t3 \r\n")).thread_count);
}

test "platform.process: status rejects numeric overflow and missing fields" {
    try std.testing.expectError(error.Overflow, process.parseProcThreads("Threads: 18446744073709551616\n"));
    try std.testing.expectError(error.Overflow, process.parseProcStatus("VmRSS: 18446744073709551615 kB\nVmSize: 1 kB\n"));
    try std.testing.expectError(error.Overflow, process.parseProcStatus("VmRSS: 1 kB\nVmSize: 1 kB\nVmHWM: 18446744073709551615 kB\n"));
    try std.testing.expectError(error.InvalidProcStatus, process.parseProcStatus("VmRSS: 1 kB\nVmSize: 1 kB\n"));
    try std.testing.expectError(error.InvalidProcStatus, process.parseProcStatus("VmSize: 1 kB\n"));
    try std.testing.expectError(error.InvalidProcStatus, process.parseProcThreads("Name: wizdns\n"));
}

test "platform.process: live thread count includes all held threads" {
    if (!probe.has_metrics) return @import("../../support/core/skip.zig").withReason("process thread metrics require Linux, macOS or Windows");
    const count = 4;
    const Worker = struct {
        fn run(entered: *std.atomic.Value(usize), ready: *std.Io.Event, release: *std.Io.Event) void {
            if (entered.fetchAdd(1, .acq_rel) + 1 == count) ready.set(std.testing.io);
            release.waitUncancelable(std.testing.io);
        }
    };
    const before = (try (try process.readProcessStatus(std.testing.io)).threads).thread_count;
    var entered: std.atomic.Value(usize) = .init(0);
    var ready: std.Io.Event = .unset;
    var release: std.Io.Event = .unset;
    var threads: [count]std.Thread = undefined;
    var initialized: usize = 0;
    defer {
        release.set(std.testing.io);
        for (threads[0..initialized]) |thread| thread.join();
    }
    for (&threads) |*thread| {
        thread.* = try std.Thread.spawn(.{}, Worker.run, .{ &entered, &ready, &release });
        initialized += 1;
    }
    ready.waitUncancelable(std.testing.io);
    const during = (try (try process.readProcessStatus(std.testing.io)).threads).thread_count;
    try std.testing.expectEqual(before + count, during);
}

test "platform.process: proc stat skips embedded parentheses and requires both counters" {
    const stat = "42 (a ) b) S 1 2 3 4 5 6 7 8 9 10\t 12";
    try std.testing.expectError(error.InvalidProcStat, process.parseProcStatWithClockTicks(stat, 100));
    const cpu = try process.parseProcStatWithClockTicks(stat ++ "  3\n", 100);
    try std.testing.expectEqual(120 * std.time.ns_per_ms, cpu.user_ns);
    try std.testing.expectEqual(30 * std.time.ns_per_ms, cpu.system_ns);
}
