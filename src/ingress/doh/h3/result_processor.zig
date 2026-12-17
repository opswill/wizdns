// DoH3 listener-thread handling for async query results and upstream continuations.

const std = @import("std");
const logger = @import("../../../observability/logger.zig");
const platform = @import("../../../platform/mod.zig");
const mailbox = @import("../../quic/result_mailbox.zig");
const request_execute = @import("../request/execute.zig");
const response_submit = @import("response_submit.zig");
const response_types = @import("../response/types.zig");
const ResponseBody = @import("../../../runtime/response_body.zig").ResponseBody;

const nghttp3 = platform.bindings.http3;
const SCOPE = "listener.doh3";

pub fn processResults(
    comptime Connection: type,
    comptime result_from_fn: anytype,
    drained: []mailbox.Mailbox.Message,
) void {
    for (drained) |*event| {
        switch (event.payload) {
            .submit, .cancel => unreachable,
            .terminal => |*r| processResult(Connection, result_from_fn, r),
        }
    }
}

pub fn processResult(
    comptime Connection: type,
    comptime result_from_fn: anytype,
    r: *mailbox.Result,
) void {
    const c: *Connection = @ptrCast(@alignCast(r.conn));

    var outcome = r.outcome;
    var response_body = ResponseBody.moveFrom(&r.response_body);
    defer response_body.deinit();

    const st = c.streams.get(r.stream_id) orelse {
        if (r.upstream) |u| {
            if (u.doh_op) |op_ptr| {
                const op: *request_execute.PendingOp = @ptrCast(@alignCast(op_ptr));
                op.discardOnOwner(u.completion);
            } else {
                var comp = u.completion;
                comp.deinit();
            }
        }
        c.finishPendingJob();
        return;
    };

    if (r.upstream) |u| {
        const op: *request_execute.PendingOp = @ptrCast(@alignCast(u.doh_op.?));
        if (c.closed or st.close_pending) {
            op.discardOnOwner(u.completion);
            st.processing = false;
            c.finishPendingJob();
            if (st.close_pending) c.removeStreamState(r.stream_id);
            return;
        }
        switch (op.resumeOnOwner(u.generation, u.completion)) {
            .pending_upstream => |pending| {
                st.receiver = c.result_ctx.results.reserveReceiver() catch {
                    logger.warnWithId(SCOPE, &r.request_id, "DoH3 续传预留结果槽失败: stream_id={d}", .{r.stream_id});
                    op.finishOnOwner();
                    outcome = .upstream_failure;
                    return finishStreamResult(c, st, r.stream_id, r.request_id, outcome, &response_body);
                };
                op.submitPendingOnOwner(pending) catch |err| {
                    var receiver = st.receiver.?;
                    st.receiver = null;
                    const ticket = receiver.ticket;
                    receiver.deinit();
                    c.result_ctx.results.abandon(ticket) catch platform.compat.process.terminateFailure();
                    logger.errWithId(SCOPE, &r.request_id, "提交后续 DoH3 异步查询失败: error={s}", .{@errorName(err)});
                    op.finishOnOwner();
                    outcome = .upstream_failure;
                    return finishStreamResult(c, st, r.stream_id, r.request_id, outcome, &response_body);
                };
                return;
            },
            .final => |final_in| {
                var final_res = final_in;
                defer final_res.deinit();
                var converted = result_from_fn(c, st, r.request_id, &final_res);
                op.finishOnOwner();
                outcome = converted.outcome;
                response_body = ResponseBody.moveFrom(&converted.response_body);
            },
        }
    }

    finishStreamResult(c, st, r.stream_id, r.request_id, outcome, &response_body);
}

fn finishStreamResult(
    c: anytype,
    st: anytype,
    stream_id: i64,
    request_id: [8]u8,
    outcome: mailbox.Outcome,
    response_body: *ResponseBody,
) void {
    defer c.finishPendingJob();

    st.processing = false;
    // If QUIC/H3 already closed this stream while the query was in flight, release StreamState immediately.
    if (st.close_pending) {
        c.removeStreamState(stream_id);
        return;
    }

    // dropStream / sendErrorResponse may synchronously invoke http3StreamCloseCallback -> deinit(st);
    // never touch st after calling them.
    if (!c.closed and !st.responded) {
        switch (outcome) {
            .ok => {
                if (response_body.slice().len != 0) {
                    const rv = response_submit.setAndSubmitDnsResponseBody(c.h3, stream_id, st, response_body) catch {
                        logger.warnWithId(SCOPE, &request_id, "响应分配 content-length 失败: protocol=doh3 stream_id={d} action=close_stream", .{stream_id});
                        c.dropStream(stream_id, st);
                        return;
                    };
                    if (rv != 0) {
                        logger.warnWithId(SCOPE, &request_id, "响应提交失败: protocol=doh3 stream_id={d} action=close_stream error={s}", .{ stream_id, std.mem.span(nghttp3.strerror(rv)) });
                        c.dropStream(stream_id, st);
                        return;
                    }
                    st.responded = true;
                    c.requestFlush();
                } else {
                    const response = response_types.emptyUpstream();
                    logger.warnWithId(SCOPE, &request_id, "上游返回空响应: protocol=doh3 stream_id={d} action=return_502", .{stream_id});
                    c.sendErrorResponse(stream_id, st, response.status, response.bodySlice());
                    return;
                }
            },
            .drop => {
                c.dropStream(stream_id, st);
                return;
            },
            .upstream_failure => {
                const response = response_types.upstreamFailure();
                c.sendErrorResponse(stream_id, st, response.status, response.bodySlice());
                return;
            },
        }
    }

    if (st.close_pending and !st.processing) {
        c.removeStreamState(stream_id);
    }
}
