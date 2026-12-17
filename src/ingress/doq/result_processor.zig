// DoQ listener-thread handling for async query results and upstream continuations.

const std = @import("std");
const logger = @import("../../observability/logger.zig");
const platform = @import("../../platform/mod.zig");
const runtime_common = @import("../../runtime/listener/mod.zig");
const dns_framing = @import("../../wire/dns/mod.zig").framing;
const doq_result = @import("../quic/result_mailbox.zig");
const ResponseBody = @import("../../runtime/response_body.zig").ResponseBody;

const SCOPE = "listener.doq";

pub fn processResults(
    comptime Connection: type,
    drained: []doq_result.Mailbox.Message,
) void {
    for (drained) |*event| {
        switch (event.payload) {
            .submit, .cancel => unreachable,
            .terminal => |*r| {
                const c: *Connection = @ptrCast(@alignCast(r.conn));
                processOne(Connection, c, r);
            },
        }
    }
}

fn processOne(comptime Connection: type, c: *Connection, r: *doq_result.Result) void {
    var response_body = ResponseBody.moveFrom(&r.response_body);
    defer response_body.deinit();
    var outcome = r.outcome;

    const st = c.streams.get(r.stream_id) orelse {
        if (r.upstream) |*u| u.completion.deinit();
        c.finishPendingJob();
        return;
    };

    if (r.upstream) |u| {
        if (!@hasField(@TypeOf(st.*), "operation")) {
            var dropped = u.completion;
            dropped.deinit();
            return finishResult(c, st, r.stream_id, r.request_id, .drop, &response_body);
        }
        if (c.closed or st.close_pending) {
            var dropped = u.completion;
            dropped.deinit();
            st.processing = false;
            c.finishPendingJob();
            if (st.close_pending) c.removeStream(r.stream_id);
            return;
        }
        var step = st.operation.resumeUpstream(u.generation, u.completion);
        switch (step) {
            .pending_upstream => |pending| {
                // Re-submit continuation on the QUIC listener thread without releasing pending_jobs.
                st.receiver = c.result_ctx.results.reserveReceiver() catch {
                    logger.warnWithId(SCOPE, &r.request_id, "DoQ 续传预留结果槽失败: stream_id={d}", .{r.stream_id});
                    outcome = .upstream_failure;
                    step = .drop;
                    return finishWithServfailOrDrop(c, st, r.stream_id, r.request_id, outcome, &response_body);
                };
                st.operation.submitPendingUpstream(pending) catch |err| {
                    var receiver = st.receiver.?;
                    st.receiver = null;
                    const ticket = receiver.ticket;
                    receiver.deinit();
                    c.result_ctx.results.abandon(ticket) catch platform.compat.process.terminateFailure();
                    logger.errWithId(SCOPE, &r.request_id, "提交后续直接异步查询失败: protocol=doq error={s}", .{@errorName(err)});
                    return finishWithServfailOrDrop(c, st, r.stream_id, r.request_id, .upstream_failure, &response_body);
                };
                return;
            },
            .final_response => |*resp| {
                response_body = ResponseBody.moveFrom(&resp.body);
                step.deinit();
                outcome = .ok;
            },
            .drop => {
                step.deinit();
                outcome = .drop;
            },
            .failed => |err| {
                step.deinit();
                logger.errWithId(SCOPE, &r.request_id, "直接异步查询失败: protocol=doq error={s}", .{@errorName(err)});
                return finishWithServfailOrDrop(c, st, r.stream_id, r.request_id, .upstream_failure, &response_body);
            },
        }
    }

    return finishResult(c, st, r.stream_id, r.request_id, outcome, &response_body);
}

fn finishWithServfailOrDrop(
    c: anytype,
    st: anytype,
    stream_id: i64,
    request_id: [8]u8,
    outcome: doq_result.Outcome,
    response_body: *ResponseBody,
) void {
    if (!c.closed and st.in_buf.items.len >= dns_framing.LENGTH_PREFIX_BYTES + st.query_len) {
        const query = st.in_buf.items[dns_framing.LENGTH_PREFIX_BYTES .. dns_framing.LENGTH_PREFIX_BYTES + st.query_len];
        if (runtime_common.query_result.buildServfailBody(c.allocator, query)) |body| {
            var owned = body;
            defer owned.deinit();
            return finishResult(c, st, stream_id, request_id, .ok, &owned);
        }
    }
    return finishResult(c, st, stream_id, request_id, outcome, response_body);
}

fn finishResult(
    c: anytype,
    st: anytype,
    stream_id: i64,
    request_id: [8]u8,
    outcome: doq_result.Outcome,
    response_body: *ResponseBody,
) void {
    defer c.finishPendingJob();

    st.processing = false;
    if (st.close_pending) {
        c.removeStream(stream_id);
        return;
    }

    switch (outcome) {
        .ok => {
            if (response_body.slice().len != 0) {
                if (!c.closed) {
                    c.queueResponseBody(st, response_body) catch |err| {
                        logger.warnWithId(SCOPE, &request_id, "提交 DoQ 响应失败: protocol=doq stream_id={d} error={s} action=drop_stream", .{ stream_id, @errorName(err) });
                        c.dropStream(stream_id) catch |drop_err| {
                            logger.warnWithId(SCOPE, &request_id, "关闭失败响应 stream 失败: protocol=doq stream_id={d} error={s}", .{ stream_id, @errorName(drop_err) });
                        };
                        return;
                    };
                    c.requestFlush();
                }
            } else if (!c.closed) {
                logger.warnWithId(SCOPE, &request_id, "上游返回空响应: protocol=doq stream_id={d} action=drop_stream", .{stream_id});
                c.dropStream(stream_id) catch |err| {
                    logger.warnWithId(SCOPE, &request_id, "关闭空响应 stream 失败: protocol=doq stream_id={d} error={s}", .{ stream_id, @errorName(err) });
                };
            }
        },
        .drop, .upstream_failure => if (!c.closed) {
            c.dropStream(stream_id) catch |err| {
                logger.warnWithId(SCOPE, &request_id, "关闭 DROP stream 失败: protocol=doq error={s}", .{@errorName(err)});
            };
        },
    }

    if (st.close_pending and !st.processing and !st.out_ready) {
        c.removeStream(stream_id);
    }
}
