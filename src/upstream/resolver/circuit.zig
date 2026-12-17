// upstream/resolver/circuit.zig - resolver circuit breaker state transitions

const std = @import("std");
const compat_atomic = @import("../../platform/mod.zig").compat.atomic;
const resolver_metrics = @import("metrics.zig");

pub fn tryEnter(
    open_until_ns: *const compat_atomic.Value(u64),
    half_open_inflight: *std.atomic.Value(u32),
    rejected_total: *compat_atomic.Value(u64),
    max_half_open: u32,
    now_ns: u64,
) !bool {
    const open_until = open_until_ns.load(.acquire);
    if (open_until == 0) return false;
    if (now_ns < open_until) {
        _ = rejected_total.fetchAdd(1, .monotonic);
        return error.CircuitOpen;
    }

    var current = half_open_inflight.load(.acquire);
    while (current < max_half_open) {
        if (half_open_inflight.cmpxchgWeak(current, current + 1, .acq_rel, .acquire)) |actual| {
            current = actual;
            continue;
        }
        // A previous probe may have changed the deadline before releasing its slot.
        const latest_open_until = open_until_ns.load(.acquire);
        if (latest_open_until == 0 or now_ns < latest_open_until) {
            rollbackProbe(half_open_inflight, true);
            if (latest_open_until == 0) return false;
            _ = rejected_total.fetchAdd(1, .monotonic);
            return error.CircuitOpen;
        }
        return true;
    }

    _ = rejected_total.fetchAdd(1, .monotonic);
    return error.CircuitOpen;
}

pub fn rollbackProbe(half_open_inflight: *std.atomic.Value(u32), entered_half_open_probe: bool) void {
    if (!entered_half_open_probe) return;
    _ = half_open_inflight.fetchSub(1, .acq_rel);
}

pub fn state(
    open_until_ns: *const compat_atomic.Value(u64),
    half_open_inflight: *const std.atomic.Value(u32),
    now_ns: u64,
) resolver_metrics.CircuitState {
    const open_until = open_until_ns.load(.acquire);
    if (open_until != 0) {
        return if (now_ns < open_until) .open else .half_open;
    }
    if (half_open_inflight.load(.acquire) != 0) return .half_open;
    return .closed;
}

pub fn noteSuccess(
    consecutive_failures: *std.atomic.Value(u32),
    open_until_ns: *compat_atomic.Value(u64),
    half_open_inflight: *std.atomic.Value(u32),
    half_open_success_total: *compat_atomic.Value(u64),
    entered_half_open_probe: bool,
) void {
    consecutive_failures.store(0, .release);
    if (entered_half_open_probe) {
        open_until_ns.store(0, .release);
        rollbackProbe(half_open_inflight, true);
        _ = half_open_success_total.fetchAdd(1, .monotonic);
    }
}

pub fn noteFailure(
    consecutive_failures: *std.atomic.Value(u32),
    open_until_ns: *compat_atomic.Value(u64),
    half_open_inflight: *std.atomic.Value(u32),
    open_total: *compat_atomic.Value(u64),
    half_open_failure_total: *compat_atomic.Value(u64),
    threshold: u32,
    open_until_target_ns: u64,
    entered_half_open_probe: bool,
) void {
    if (threshold == 0) return;

    if (entered_half_open_probe) {
        consecutive_failures.store(0, .release);
        open_until_ns.store(open_until_target_ns, .release);
        rollbackProbe(half_open_inflight, true);
        _ = open_total.fetchAdd(1, .monotonic);
        _ = half_open_failure_total.fetchAdd(1, .monotonic);
        return;
    }

    // Ignore stale in-flight failures completing while the circuit is already open.
    if (open_until_ns.load(.acquire) != 0) return;

    const failures = consecutive_failures.fetchAdd(1, .acq_rel) + 1;
    if (failures >= threshold) {
        consecutive_failures.store(0, .release);
        if (open_until_ns.cmpxchgStrong(0, open_until_target_ns, .acq_rel, .acquire) == null) {
            _ = open_total.fetchAdd(1, .monotonic);
        }
    }
}
