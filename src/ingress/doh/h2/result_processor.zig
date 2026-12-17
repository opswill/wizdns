// HTTP/2 DoH poller result mailbox processing.

const std = @import("std");
const logger = @import("../../../observability/logger.zig");
const compat = @import("../../../platform/compat/mod.zig");
const request_execute = @import("../request/execute.zig");
const response_types = @import("../response/types.zig");
const ResponseBody = @import("../../../runtime/response_body.zig").ResponseBody;

pub fn Handler(comptime Ctx: type) type {
    return struct {
        fn touchConnectionAfterResult(loop: anytype, conn: anytype) void {
            if (conn.result_touch_queued) return;
            loop.touched_conns.push(conn);
            conn.result_touch_queued = true;
        }

        pub fn processResults(loop: anytype) void {
            std.debug.assert(loop.result_drain.capacity != 0);
            loop.result_drain.items.len = loop.results.drainTo(loop.result_drain.allocatedSlice());

            for (loop.result_drain.items) |message| {
                const result = switch (message.payload) {
                    .terminal => |result| result,
                    .submit, .cancel => unreachable,
                };
                loop.results.release(message.ticket) catch compat.process.terminateFailure();
                processResult(loop, result, true);
            }

            while (loop.touched_conns.pop()) |conn| {
                conn.result_touch_queued = false;
                if (conn.reaped.load(.acquire)) continue;
                if (conn.closed.load(.acquire)) {
                    Ctx.processClosingConn(loop, conn);
                    continue;
                }

                conn.refreshIdleDeadline();
                Ctx.flushSendNonBlocking(&conn.tls_session, conn.allocator, &conn.pending_send, &conn.pending_send_off, &conn.pending_send_wait, conn.session) catch |err| {
                    Ctx.closeConnection(loop, conn, Ctx.driveErrorReason(err), @errorName(err));
                    continue;
                };
                Ctx.updatePollRegistration(loop, conn) catch {
                    Ctx.closeConnection(loop, conn, .internal_error, "更新 HTTP/2 事件失败");
                    continue;
                };
                _ = Ctx.maybeCloseConnection(loop, conn);
            }
        }

        pub fn processInlineResult(loop: anytype, res_in: anytype) void {
            processResult(loop, res_in, false);
        }

        fn processResult(loop: anytype, res_in: anytype, comptime touch_after: bool) void {
            var res = res_in;
            const conn = res.conn;
            const state = res.stream_state;

            if (@hasField(@TypeOf(res), "upstream")) {
                if (res.upstream) |u| {
                    res.upstream = null;
                    const op: *request_execute.PendingOp = u.op;
                    if (conn.closed.load(.acquire) or state.close_pending or state.stream_id != res.stream_id) {
                        op.discardOnOwner(u.completion);
                        res.kind = .drop;
                    } else {
                        switch (op.resumeOnOwner(u.generation, u.completion)) {
                            .pending_upstream => |pending| {
                                state.receiver = loop.results.reserveReceiver() catch {
                                    loop.runtime.runtime_metrics.noteAdmissionRejectedResultQueue();
                                    op.finishOnOwner();
                                    var err_resp = response_types.busy();
                                    res.kind = .@"error";
                                    res.status = err_resp.status;
                                    res.content_type = err_resp.content_type;
                                    res.body = ResponseBody.moveFrom(&err_resp.body);
                                    return deliverFinalResult(loop, res, touch_after);
                                };
                                op.submitPendingOnOwner(pending) catch |err| {
                                    var receiver = state.receiver.?;
                                    state.receiver = null;
                                    const ticket = receiver.ticket;
                                    receiver.deinit();
                                    loop.results.abandon(ticket) catch compat.process.terminateFailure();
                                    logger.errWithId(Ctx.scope, &res.request_id, "提交后续 HTTP/2 异步查询失败: error={s}", .{@errorName(err)});
                                    op.finishOnOwner();
                                    var err_resp = response_types.upstreamFailure();
                                    res.kind = .@"error";
                                    res.status = err_resp.status;
                                    res.content_type = err_resp.content_type;
                                    res.body = ResponseBody.moveFrom(&err_resp.body);
                                    return deliverFinalResult(loop, res, touch_after);
                                };
                                return;
                            },
                            .final => |final_in| {
                                var final_res = final_in;
                                defer final_res.deinit();
                                res = Ctx.resultFrom(conn, state, res.request_id, res.stream_id, &final_res);
                                op.finishOnOwner();
                            },
                        }
                    }
                }
            }

            deliverFinalResult(loop, res, touch_after);
        }

        fn deliverFinalResult(loop: anytype, res_in: anytype, comptime touch_after: bool) void {
            var res = res_in;
            const conn = res.conn;
            const state = res.stream_state;

            state.inflight_query = false;

            if (conn.closed.load(.acquire)) {
                res.body.deinit();
                conn.finishInflightQuery();
                if (state.close_pending) Ctx.destroyStream(&conn.conn_ctx, state);
                Ctx.processClosingConn(loop, conn);
                return;
            }

            if (state.close_pending) {
                res.body.deinit();
                conn.finishInflightQuery();
                Ctx.destroyStream(&conn.conn_ctx, state);
                // Re-arm idle deadline when the last canceled stream completes.
                if (touch_after) touchConnectionAfterResult(loop, conn);
                _ = Ctx.maybeCloseConnection(loop, conn);
                return;
            }

            if (state.stream_id != res.stream_id) {
                res.body.deinit();
                conn.finishInflightQuery();
                if (touch_after) touchConnectionAfterResult(loop, conn);
                _ = Ctx.maybeCloseConnection(loop, conn);
                return;
            }

            switch (res.kind) {
                .drop => {
                    logger.debugWithId(Ctx.scope, &res.request_id, "不发送响应: protocol=http2 reason=drop stream_id={d}", .{res.stream_id});
                    Ctx.resetStream(conn.session, res.stream_id) catch |err| {
                        logger.errWithId(Ctx.scope, &res.request_id, "关闭 DROP stream 失败: protocol=http2 error={s}", .{@errorName(err)});
                        conn.finishInflightQuery();
                        Ctx.closeConnection(loop, conn, .internal_error, "关闭 DROP stream 失败");
                        return;
                    };
                    // resetStream 后 state 可能已释放，只保留 connection 级刷新。
                    conn.finishInflightQuery();
                    if (touch_after) touchConnectionAfterResult(loop, conn);
                    return;
                },
                .response, .@"error" => {
                    Ctx.submitResponseForState(conn.session, state, res.status, res.content_type, &res.body) catch |err| {
                        logger.errWithId(Ctx.scope, &res.request_id, "提交响应失败: protocol=http2 error={s}", .{@errorName(err)});
                        res.body.deinit();
                        conn.finishInflightQuery();
                        const close_pending = state.close_pending;
                        Ctx.resetStream(conn.session, res.stream_id) catch |reset_err| {
                            logger.errWithId(Ctx.scope, &res.request_id, "提交响应失败后重置 stream 失败: protocol=http2 error={s}", .{@errorName(reset_err)});
                            Ctx.closeConnection(loop, conn, .internal_error, "提交响应失败后重置 stream 失败");
                            return;
                        };
                        if (close_pending) {
                            Ctx.destroyStream(&conn.conn_ctx, state);
                        }
                        if (touch_after) touchConnectionAfterResult(loop, conn);
                        _ = Ctx.maybeCloseConnection(loop, conn);
                        return;
                    };
                },
            }

            conn.finishInflightQuery();
            if (state.close_pending) {
                Ctx.destroyStream(&conn.conn_ctx, state);
            }
            if (touch_after) {
                touchConnectionAfterResult(loop, conn);
            }
        }
    };
}
