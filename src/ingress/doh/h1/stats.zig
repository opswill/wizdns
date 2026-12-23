// HTTP/1.1 poller counters and logging.

const stream_stats = @import("../../../runtime/listener/stream_stats.zig");
const logger = @import("../../../observability/logger.zig");

const SCOPE = "listener.doh.http1";

pub const PollerStats = struct {
    base: stream_stats.StreamPollerStats = .{},
    requests_keep_alive: u64 = 0,

    pub fn noteRequest(self: *PollerStats, keep_alive: bool) void {
        self.base.noteRequest();
        if (keep_alive) self.requests_keep_alive += 1;
    }
};

pub fn logPollerStats(poller: anytype) void {
    const stats = &poller.stats.base;
    const closed = stats.closed;
    const requests_total = stats.requests_total;
    const avg_reqs_per_closed_conn_x100 = stream_stats.ratioX100(stats.close_requests_total, closed);
    const keep_alive_ratio_x100 = stream_stats.ratioX100(poller.stats.requests_keep_alive, requests_total);
    logger.info(
        SCOPE,
        "HTTP/1.1 poller 统计: poller={d} accepted_total={d} live_peak={d} closed={d} query_queue_full={d} requests_total={d} keepalive={d}% avg_req_per_conn={d}.{d:0>2} close_multi={d} close_one={d} close_zero={d}",
        .{
            poller.poller_id,
            stats.accepted,
            stats.live_peak,
            closed,
            stats.queue_full,
            requests_total,
            keep_alive_ratio_x100,
            avg_reqs_per_closed_conn_x100 / 100,
            avg_reqs_per_closed_conn_x100 % 100,
            stats.close_multi_requests,
            stats.close_one_request,
            stats.close_zero_requests,
        },
    );
}
