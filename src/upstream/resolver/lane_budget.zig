// Resolver runtime lane budget reservation.

const platform = @import("../../platform/mod.zig");
const lane_primitives = @import("lanes.zig");

const compat_signal = platform.compat.signal;
const compat_time = platform.compat.time;

fn tryReserve(resolver: anytype, driver_count: usize, hint_idx: usize) ?usize {
    if (!resolver.tryReserveQuery()) return null;
    const extra = resolver.fallback_h1_drivers;
    const primary = driver_count - extra;
    const lanes = resolver.runtime_lanes;
    if (lane_primitives.tryReserveRuntimeLaneIndex(lanes, primary, hint_idx)) |idx| return idx;
    // A saturated H2/H3 peer (even with a one-stream limit) never authorizes
    // an ALPN downgrade. Only the owner publishes a confirmed H1 selection.
    if (extra != 0) {
        for (lanes[0..primary]) |*lane| {
            if (!lane.confirmed_http1.load(.acquire)) continue;
            if (lane_primitives.tryReserveRuntimeLaneIndex(lanes[primary..], extra, hint_idx)) |idx| return primary + idx;
            break;
        }
    }
    resolver.noteQueryFinished();
    return null;
}

pub fn tryReserveRuntimeLane(
    resolver: anytype,
    driver_count: usize,
    hint_idx: usize,
    deadline_ns: u64,
) !usize {
    if (compat_signal.shouldStop()) return error.Interrupted;
    if (compat_time.monotonicNs() >= deadline_ns) {
        _ = resolver.transport_budget_rejected_total.fetchAdd(1, .monotonic);
        return error.Timeout;
    }
    if (tryReserve(resolver, driver_count, hint_idx)) |idx| return idx;

    resolver.noteRuntimePressure();
    _ = resolver.transport_budget_rejected_total.fetchAdd(1, .monotonic);
    return error.UpstreamBusy;
}
