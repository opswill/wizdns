// HTTP/1.1 poller statistics logging.

const logger = @import("../../../observability/logger.zig");

const SCOPE = "listener.doh.http1";

pub fn logPollerStats(poller: anytype) void {
    const closed = poller.stats.closed;
    const requests_total = poller.stats.requests_total;
    const avg_reqs_per_closed_conn_x100 = if (closed == 0) @as(usize, 0) else (poller.stats.close_requests_total * 100) / closed;
    const keep_alive_ratio_x100 = if (requests_total == 0) @as(usize, 0) else (poller.stats.requests_keep_alive * 100) / requests_total;
    logger.info(
        SCOPE,
        "HTTP/1.1 poller 统计: poller={d} accepted_total={d} live_peak={d} closed={d} query_queue_full={d} requests_total={d} keepalive={d}% avg_req_per_conn={d}.{d:0>2} close_multi={d} close_one={d} close_zero={d}",
        .{
            poller.poller_id,
            poller.stats.accepted,
            poller.stats.live_peak,
            closed,
            poller.stats.queue_full,
            requests_total,
            keep_alive_ratio_x100,
            avg_reqs_per_closed_conn_x100 / 100,
            avg_reqs_per_closed_conn_x100 % 100,
            poller.stats.close_multi_requests,
            poller.stats.close_one_request,
            poller.stats.close_zero_requests,
        },
    );
}
