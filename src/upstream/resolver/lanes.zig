// upstream/resolver/lanes.zig - resolver lane primitives

pub const RuntimeLaneCapacity = struct {
    connection_active: bool = false,
    connection_ready: bool = false,
    peer_capacity_known: bool = false,
    peer_stream_capacity: usize = 0,
};

pub const RuntimeCapacitySnapshot = struct {
    active_lanes: usize = 0,
    ready_lanes: usize = 0,
    peer_capacity_known_lanes: usize = 0,
    peer_stream_capacity_total: usize = 0,
};

pub fn snapshotRuntimeCapacity(lane_items: anytype, total_driver_count: usize) RuntimeCapacitySnapshot {
    var snapshot: RuntimeCapacitySnapshot = .{};
    if (total_driver_count == 0) return snapshot;

    for (lane_items[0..total_driver_count]) |*lane| {
        const capacity = lane.capacitySnapshot();
        if (capacity.connection_active or lane.inflight() != 0) {
            snapshot.active_lanes += 1;
        }
        if (capacity.connection_ready) {
            snapshot.ready_lanes += 1;
        }
        if (capacity.peer_capacity_known) {
            snapshot.peer_capacity_known_lanes += 1;
        }
        snapshot.peer_stream_capacity_total +|= capacity.peer_stream_capacity;
    }
    return snapshot;
}

pub fn tryReserveRuntimeLaneIndex(
    lane_items: anytype,
    total_driver_count: usize,
    hint_idx: usize,
) ?usize {
    if (total_driver_count == 0) return null;

    const eligible = lane_items[0..total_driver_count];

    // Start from the caller's rotating hint so a ready lane can be selected
    // without ranking the entire pool on every query.
    var preferred_bootstrap_idx: ?usize = null;
    var preferred_pending_idx: ?usize = null;
    var cold_idx: ?usize = null;
    var offset: usize = 0;
    while (offset < eligible.len) : (offset += 1) {
        const idx = (hint_idx + offset) % eligible.len;
        const lane = &eligible[idx];
        const inflight = lane.inflight();
        const storage_capacity = lane.operationCapacity();
        const capacity = lane.capacitySnapshot();

        if (capacity.connection_ready and capacity.peer_capacity_known) {
            const total_capacity = @max(capacity.peer_stream_capacity, inflight);
            const spare_capacity = total_capacity -| inflight;
            if (spare_capacity == 0) continue;
            if (lane.tryReserve(total_capacity)) return idx;
            continue;
        }

        if (inflight < storage_capacity and preferred_pending_idx == null) {
            preferred_pending_idx = idx;
        }

        if (capacity.connection_active or inflight != 0) {
            if (inflight >= storage_capacity) continue;
            if (preferred_bootstrap_idx == null) {
                preferred_bootstrap_idx = idx;
            }
            continue;
        }
        if (cold_idx == null) cold_idx = idx;
    }

    if (cold_idx) |idx| {
        const lane = &eligible[idx];
        if (lane.tryReserve(lane.operationCapacity())) return idx;
    }

    if (preferred_bootstrap_idx) |idx| {
        const lane = &eligible[idx];
        if (lane.tryReserve(lane.operationCapacity())) {
            return idx;
        }
    }

    if (preferred_pending_idx) |idx| {
        const lane = &eligible[idx];
        if (lane.tryReserve(lane.operationCapacity())) return idx;
    }
    return null;
}
