// runtime/listener/stream_stats.zig - stream listener poller counters and logging
const logger = @import("../../observability/logger.zig");
const stream_connection = @import("stream_connection.zig");

pub const StreamPollerStats = struct {
    accepted: u64 = 0,
    live_peak: usize = 0,
    closed: u64 = 0,
    requests_total: u64 = 0,
    queue_full: u64 = 0,
    peer_eof: u64 = 0,
    peer_hup: u64 = 0,
    timeout: u64 = 0,
    write_error: u64 = 0,
    protocol_error: u64 = 0,
    internal_error: u64 = 0,
    close_zero_requests: u64 = 0,
    close_one_request: u64 = 0,
    close_multi_requests: u64 = 0,
    close_requests_total: u64 = 0,

    pub fn noteAccepted(self: *StreamPollerStats, live_count: usize) void {
        self.accepted += 1;
        self.live_peak = @max(self.live_peak, live_count);
    }

    pub fn noteRequest(self: *StreamPollerStats) void {
        self.requests_total += 1;
    }

    pub fn noteClose(self: *StreamPollerStats, reason: stream_connection.StreamCloseReason, request_count: u64) void {
        self.closed += 1;
        self.close_requests_total += request_count;
        switch (request_count) {
            0 => self.close_zero_requests += 1,
            1 => self.close_one_request += 1,
            else => self.close_multi_requests += 1,
        }

        switch (reason) {
            .queue_full => self.queue_full += 1,
            .peer_eof => self.peer_eof += 1,
            .peer_hup => self.peer_hup += 1,
            .timeout => self.timeout += 1,
            .write_error => self.write_error += 1,
            .protocol_error => self.protocol_error += 1,
            .read_error, .internal_error => self.internal_error += 1,
            .stopping, .completed => {},
        }
    }
};

pub fn ratioX100(total: u64, count: u64) u128 {
    if (count == 0) return 0;
    return @as(u128, total) * 100 / count;
}

pub fn logStreamPollerStats(scope: []const u8, protocol_label: []const u8, poller_id: usize, stats: *const StreamPollerStats) void {
    const closed = stats.closed;
    const avg_reqs_per_closed_conn_x100 = ratioX100(stats.close_requests_total, closed);
    logger.info(
        scope,
        "{s} poller 统计: poller={d} accepted={d} live_peak={d} closed={d} requests_total={d} queue_full={d} timeout={d} peer_eof={d} avg_req_per_conn={d}.{d:0>2} close_multi={d} close_one={d} close_zero={d}",
        .{
            protocol_label,
            poller_id,
            stats.accepted,
            stats.live_peak,
            closed,
            stats.requests_total,
            stats.queue_full,
            stats.timeout,
            stats.peer_eof,
            avg_reqs_per_closed_conn_x100 / 100,
            avg_reqs_per_closed_conn_x100 % 100,
            stats.close_multi_requests,
            stats.close_one_request,
            stats.close_zero_requests,
        },
    );
}
