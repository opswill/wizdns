// Verify proc status size boundaries through the production process APIs.
const std = @import("std");
const probe = @import("../../support/platform/process_probe.zig");
const process = @import("wizdns").platform.compat.process;

fn readStatus(comptime length: usize, buffers: []const []u8, offset: u64) usize {
    const content = "VmRSS: 1 kB\nVmSize: 2 kB\nVmHWM: 4 kB\nThreads: 3\n";
    var copied: usize = 0;
    for (buffers) |buffer| {
        for (buffer) |*byte| {
            const position = offset + copied;
            if (position >= length) return copied;
            byte.* = if (position < content.len) content[@intCast(position)] else ' ';
            copied += 1;
        }
    }
    return copied;
}

fn exact(_: ?*anyopaque, _: std.Io.File, buffers: []const []u8, offset: u64) std.Io.File.ReadPositionalError!usize {
    return readStatus(8192, buffers, offset);
}
fn oversized(_: ?*anyopaque, _: std.Io.File, buffers: []const []u8, offset: u64) std.Io.File.ReadPositionalError!usize {
    return readStatus(8193, buffers, offset);
}

test "process status accepts exact capacity and rejects truncated data" {
    if (!probe.has_proc_status) return probe.requireProcStatus();
    var vtable = std.testing.io.vtable.*;
    var io = std.testing.io;
    io.vtable = &vtable;
    vtable.fileReadPositional = exact;
    const status = try process.readProcessStatus(io);
    const memory = try status.memory;
    try std.testing.expectEqual(@as(u64, 1024), memory.resident_bytes);
    try std.testing.expectEqual(@as(u64, 2048), memory.virtual_bytes);
    try std.testing.expectEqual(@as(u64, 4096), memory.peak_resident_bytes);
    try std.testing.expectEqual(@as(u64, 3), (try status.threads).thread_count);
    vtable.fileReadPositional = oversized;
    try std.testing.expectError(error.FileTooBig, process.readProcessStatus(io));
}

const StatusFixture = struct {
    var content: []const u8 = "";
    var reads: usize = 0;

    fn read(_: ?*anyopaque, _: std.Io.File, buffers: []const []u8, offset: u64) std.Io.File.ReadPositionalError!usize {
        reads += 1;
        var copied: usize = 0;
        for (buffers) |buffer| {
            const position = offset + copied;
            if (position >= content.len) break;
            const size = @min(buffer.len, content.len - @as(usize, @intCast(position)));
            @memcpy(buffer[0..size], content[@intCast(position)..][0..size]);
            copied += size;
        }
        return copied;
    }
};

test "process status shares one read and retains independent field errors" {
    if (!probe.has_proc_status) return probe.requireProcStatus();
    var vtable = std.testing.io.vtable.*;
    var io = std.testing.io;
    io.vtable = &vtable;
    vtable.fileReadPositional = StatusFixture.read;
    for ([_][]const u8{
        "VmRSS: 1 kB\nVmSize: 2 kB\nVmHWM: 4 kB\nThreads: 3\n",
        "VmRSS: invalid\nVmSize: 2 kB\nVmHWM: 4 kB\nThreads: 3\n",
        "VmRSS: 1 kB\nVmSize: 2 kB\nVmHWM: 4 kB\nThreads: invalid\n",
    }, 0..) |content, index| {
        StatusFixture.content = content;
        StatusFixture.reads = 0;
        const status = try process.readProcessStatus(io);
        // One data read followed by EOF, independent of the number of metrics.
        try std.testing.expectEqual(@as(usize, 2), StatusFixture.reads);
        if (index == 1) {
            try std.testing.expectError(error.InvalidProcStatus, status.memory);
        } else {
            try std.testing.expectEqual(@as(u64, 1024), (try status.memory).resident_bytes);
        }
        if (index == 2) {
            try std.testing.expectError(error.InvalidProcStatus, status.threads);
        } else {
            try std.testing.expectEqual(@as(u64, 3), (try status.threads).thread_count);
        }
    }
}
