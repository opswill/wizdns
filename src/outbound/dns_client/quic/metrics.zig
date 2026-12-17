// outbound/dns_client/quic/metrics.zig - QUIC DNS client metrics snapshots
const std = @import("std");
const async_driver = @import("../async_driver.zig");

pub fn handshakePending(active_streams: usize) async_driver.DriverMetricsSnapshot {
    return .{
        .multiplexed_connection_active = true,
        .multiplexed_connection_ready = false,
        .multiplexed_peer_capacity_known = false,
        .multiplexed_peer_stream_capacity = active_streams,
    };
}

pub fn withPeerCapacity(active_streams: usize, ready: bool, streams_left: u64) async_driver.DriverMetricsSnapshot {
    const total_capacity = active_streams +| @as(usize, @intCast(@min(streams_left, std.math.maxInt(usize) -| active_streams)));
    return .{
        .multiplexed_connection_active = true,
        .multiplexed_connection_ready = ready,
        .multiplexed_peer_capacity_known = true,
        .multiplexed_peer_stream_capacity = @max(active_streams, total_capacity),
    };
}
