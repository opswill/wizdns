// runtime/listener/deadline.zig - listener deadline arithmetic
const std = @import("std");
const compat_time = @import("../../platform/mod.zig").compat.time;

pub fn afterMs(timeout_ms: u64) u64 {
    return compat_time.monotonicNs() +| (timeout_ms *| std.time.ns_per_ms);
}

pub fn remainingMs(now_ns: u64, deadline_ns: u64, cap_ms: ?u64) i32 {
    if (deadline_ns <= now_ns) return 0;

    const remaining_ms = compat_time.pollTimeoutMs(deadline_ns - now_ns);
    const cap = cap_ms orelse return remaining_ms;
    const cap_i32: i32 = @intCast(@min(cap, @as(u64, std.math.maxInt(i32))));
    return @min(remaining_ms, cap_i32);
}
