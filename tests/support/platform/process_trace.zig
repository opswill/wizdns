// Linux syscall fault injection and send observation for real process regressions.
const std = @import("std");
const compat = @import("wizdns").platform.compat;
const tmpdir = @import("../core/tmpdir.zig");
const skip = @import("../core/skip.zig");

pub const Capability = enum { event_queue, control_wakeup };
pub const Fault = struct {
    capability: Capability,
    failure: enum { unavailable, resource_exhausted },
};
pub const Mode = union(enum) {
    fallback,
    blocked_send,
    observed_send: bool,
    fault: Fault,
};

pub fn requireSupported() !void {
    if (@import("builtin").os.tag != .linux) {
        return skip.withReason("requires Linux strace syscall injection or socket send observation");
    }
    var probe = std.process.spawn(std.testing.io, .{
        .argv = &.{ "strace", "-V" },
        .stdin = .ignore,
        .stdout = .ignore,
        .stderr = .ignore,
    }) catch |err| switch (err) {
        error.FileNotFound => return skip.withReason("strace is unavailable on PATH"),
        else => return err,
    };
    defer probe.kill(std.testing.io);
    const term = try probe.wait(std.testing.io);
    if (term == .exited and term.exited == 127) {
        return skip.withReason("strace could not execute (exit 127)");
    }
    try std.testing.expectEqual(std.process.Child.Term{ .exited = 0 }, term);
}

/// The caller checks tracer availability before creating its process fixture.
pub fn spawn(cwd: std.Io.Dir, executable: []const u8, config: []const u8, stderr: std.Io.File, mode: Mode) !std.process.Child {
    if (@import("builtin").os.tag != .linux) return error.SkipZigTest;
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    var argv: std.ArrayList([]const u8) = .empty;
    try argv.appendSlice(a, &.{ "strace", "-D", "-f", "-qq", "-o", try a.print("{s}.send.trace", .{config}) });
    switch (mode) {
        .fallback => try argv.appendSlice(a, &.{ "-e", "trace=epoll_create1,eventfd2", "-e", "inject=epoll_create1:error=ENOSYS" }),
        // sendto also carries control wakeups; only message APIs carry datagram queues.
        .blocked_send => try argv.appendSlice(a, &.{ "-e", "trace=sendto,sendmsg,sendmmsg", "-e", "inject=sendmsg:error=EAGAIN:when=3", "-e", "inject=sendmmsg:error=EAGAIN:when=1" }),
        .observed_send => |force_poll| {
            try argv.appendSlice(a, &.{ "-yy", "-e", "trace=sendto,sendmsg,sendmmsg,write,epoll_create1" });
            if (force_poll) try argv.appendSlice(a, &.{ "-e", "inject=epoll_create1:error=ENOSYS" });
        },
        .fault => |fault| {
            const syscall = switch (fault.capability) {
                .event_queue => "epoll_create1",
                .control_wakeup => "eventfd2",
            };
            const code = switch (fault.failure) {
                .unavailable => "ENOSYS",
                .resource_exhausted => "EMFILE",
            };
            try argv.appendSlice(a, &.{ "-e", "trace=epoll_create1,eventfd2", "-e", try a.print("inject={s}:error={s}", .{ syscall, code }) });
        },
    }
    try argv.appendSlice(a, &.{ "--", executable, "-c", config });
    return @import("subprocess.zig").spawn(std.testing.io, a, argv.items, cwd, stderr);
}

pub fn expectInjectedSend(tmp: *tmpdir.Tmp, filename: []const u8) !void {
    const file = try tmp.dir().openFile(std.testing.io, filename, .{});
    defer file.close(std.testing.io);
    var buffer: [65536]u8 = undefined;
    const count = try file.readPositionalAll(std.testing.io, &buffer, 0);
    try std.testing.expect(count < buffer.len);
    var lines = std.mem.splitScalar(u8, buffer[0..count], '\n');
    while (lines.next()) |line| {
        if (std.mem.find(u8, line, "EAGAIN") != null and std.mem.find(u8, line, "(INJECTED)") != null) return;
    }
    return error.MissingInjectedSend;
}

pub fn traceSize(tmp: *tmpdir.Tmp, trace_name: []const u8) !u64 {
    const file = try tmp.dir().openFile(std.testing.io, trace_name, .{});
    defer file.close(std.testing.io);
    return (try file.stat(std.testing.io)).size;
}
pub fn waitBlocked(tmp: *tmpdir.Tmp, trace_name: []const u8, start: u64, port: u16) !void {
    var marker_buffer: [64]u8 = undefined;
    const marker = try std.mem.print(&marker_buffer, "TCP:[127.0.0.1:{d}->", .{port});
    return waitForMarker(tmp, trace_name, start, marker);
}

fn waitForMarker(tmp: *tmpdir.Tmp, trace_name: []const u8, start: u64, marker: []const u8) !void {
    const deadline = compat.time.monotonicNs() + 5 * std.time.ns_per_s;
    const buffer = try std.testing.allocator.alloc(u8, 1024 * 1024);
    defer std.testing.allocator.free(buffer);
    while (compat.time.monotonicNs() < deadline) {
        const file = try tmp.dir().openFile(std.testing.io, trace_name, .{});
        defer file.close(std.testing.io);
        const n = try file.readPositionalAll(std.testing.io, buffer, start);
        if (n == buffer.len) return error.TraceLimitExceeded;
        var lines = std.mem.splitScalar(u8, buffer[0..n], '\n');
        while (lines.next()) |line| {
            if (std.mem.find(u8, line, "EAGAIN") != null and std.mem.find(u8, line, marker) != null) {
                try std.testing.expect(std.mem.find(u8, line, "INJECTED") == null);
                return;
            }
        }
        // Bounded observation of the tracer's file, not a delay used to assume saturation.
        compat.time.sleepNs(10 * std.time.ns_per_ms);
    }
    return error.RealSendDidNotBlock;
}
