// Independent native process observations and exit callbacks for platform tests.
const std = @import("std");
const builtin = @import("builtin");
const process = @import("wizdns").platform.compat.process;
const skip = @import("../core/skip.zig");

pub const has_metrics = switch (builtin.os.tag) {
    .linux, .windows, .macos => true,
    else => false,
};
pub const has_proc_status = builtin.os.tag == .linux;
pub const has_fd_metrics = builtin.os.tag == .linux or builtin.os.tag == .macos;
pub const memory_counts_virtual_address_space = builtin.os.tag != .windows;
// Windows processes maintain OS-managed thread-pool workers whose count can
// vary slightly between process launches.
pub const thread_count_os_slack: usize = if (builtin.os.tag == .windows) 4 else 0;

pub fn requireProcStatus() !void {
    if (!has_proc_status) {
        return skip.withReason("process status read contracts require the Linux /proc status source");
    }
}

extern "c" fn atexit(*const fn () callconv(.c) void) c_int;
fn cleanupMustNotRun() callconv(.c) void {
    std.c._exit(99);
}
pub fn registerForbiddenCleanup() !void {
    if (atexit(cleanupMustNotRun) != 0) return error.ExitCallbackRegistrationFailed;
}

pub fn cpuReference() !process.ProcessCpuStats {
    if (builtin.os.tag != .macos) {
        return skip.withReason("CPU reference comparison targets macOS Mach accounting");
    }
    const value = std.posix.getrusage(std.posix.rusage.SELF);
    return .{ .user_ns = ns(value.utime), .system_ns = ns(value.stime) };
}
fn ns(value: std.posix.timeval) u64 {
    return @as(u64, @intCast(value.sec)) * std.time.ns_per_s + @as(u64, @intCast(value.usec)) * std.time.ns_per_us;
}
