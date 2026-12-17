// HTTP/1.1 DoH async result application and response start flow.

const logger = @import("../../../observability/logger.zig");
const metrics_registry = @import("../../../observability/metrics_registry.zig");
const metrics_lib = @import("../../../observability/metrics.zig");
const compat = @import("../../../platform/compat/mod.zig");
const ResponseBody = @import("../../../runtime/response_body.zig").ResponseBody;
const stream_connection = @import("../../../runtime/listener/stream_connection.zig");
const response_mod = @import("response.zig");
const response_types = @import("../response/types.zig");

pub fn Handler(comptime Ctx: type) type {
    return struct {
        pub fn applyAsyncResult(loop: anytype, conn: anytype, event_in: Ctx.AsyncResultEvent) void {
            var event = event_in;
            const req = event.request;

            if (@hasField(Ctx.AsyncResultEvent, "upstream")) {
                if (event.upstream) |u| {
                    event.upstream = null;
                    if (conn.closed.load(.acquire) or req.cancel_requested.load(.acquire)) {
                        u.op.discardOnOwner(u.completion);
                        event.result = .{ .drop = true };
                    } else {
                        switch (u.op.resumeOnOwner(u.generation, u.completion)) {
                            .pending_upstream => |pending| {
                                req.receiver = loop.results.reserveReceiver() catch {
                                    loop.runtime.runtime_metrics.noteAdmissionRejectedResultQueue();
                                    u.op.finishOnOwner();
                                    var busy = response_types.busy();
                                    event.status = busy.status;
                                    event.content_type = busy.content_type;
                                    event.result = .{ .response_body = ResponseBody.moveFrom(&busy.body) };
                                    return deliverFinalEvent(loop, conn, event);
                                };
                                u.op.submitPendingOnOwner(pending) catch |err| {
                                    var receiver = req.receiver.?;
                                    req.receiver = null;
                                    const ticket = receiver.ticket;
                                    receiver.deinit();
                                    loop.results.abandon(ticket) catch compat.process.terminateFailure();
                                    logger.errWithId(Ctx.scope, &event.request_id, "提交后续 HTTP/1.1 异步查询失败: error={s}", .{@errorName(err)});
                                    u.op.finishOnOwner();
                                    var fail = response_types.upstreamFailure();
                                    event.status = fail.status;
                                    event.content_type = fail.content_type;
                                    event.result = .{ .response_body = ResponseBody.moveFrom(&fail.body) };
                                    return deliverFinalEvent(loop, conn, event);
                                };
                                return;
                            },
                            .final => |final_in| {
                                var final_res = final_in;
                                defer final_res.deinit();
                                event = Ctx.eventFromResult(conn, req, &final_res);
                                u.op.finishOnOwner();
                            },
                        }
                    }
                }
            }

            deliverFinalEvent(loop, conn, event);
        }

        fn deliverFinalEvent(loop: anytype, conn: anytype, event: Ctx.AsyncResultEvent) void {
            var result = event.result;
            const req = event.request;
            Ctx.finishPendingRequestQuery(conn);

            if (conn.closed.load(.acquire)) {
                result.deinit();
                Ctx.destroyPendingRequest(conn, req);
                return;
            }

            if (result.drop) {
                req.response_drop = true;
            } else {
                req.response_status = event.status;
                req.response_content_type = event.content_type;
                req.response_result = result;
                req.response_ready = true;
                result.response_body = .empty;
            }

            if (conn.phase != .writing and Ctx.connHasReadyHeadResponse(conn)) {
                if (maybeStartHeadResponse(loop, conn)) {
                    Ctx.driveWritable(loop, conn);
                }
                return;
            }

            if (conn.phase == .reading) {
                if (Ctx.connCanAcceptMoreRequests(conn) and Ctx.connHasPendingInput(conn)) {
                    Ctx.deferReady(loop, conn, .read);
                    return;
                }
                Ctx.updatePollRegistration(loop, conn) catch Ctx.closeConnection(loop, conn, .internal_error, "更新 HTTP/1.1 结果状态失败");
            }
        }

        pub fn maybeStartHeadResponse(loop: anytype, conn: anytype) bool {
            const req = Ctx.headPendingRequest(conn) orelse return false;
            if (!req.response_ready and !req.response_drop) return false;

            if (req.response_drop) {
                logger.debugWithId(Ctx.scope, &req.request_id, "不发送响应: protocol=http1 reason=drop", .{});
                conn.close_reason = .drop;
                Ctx.closeConnection(loop, conn, .completed, "DROP 请求完成");
                return false;
            }

            var body = req.response_result.moveBody();
            beginResponseBody(
                conn,
                req.response_status,
                response_mod.reasonPhrase(req.response_status),
                req.response_content_type,
                req.keep_alive and !(conn.close_after_response and Ctx.pendingRequestCount(conn) == 1 and !Ctx.connHasInflightRequests(conn)),
                &body,
            ) catch {
                body.deinit();
                Ctx.closeConnection(loop, conn, .internal_error, "准备响应失败");
                return false;
            };
            conn.current_request_id = req.request_id;
            return true;
        }

        pub fn beginResponseBody(
            conn: anytype,
            status: u16,
            reason: []const u8,
            content_type: []const u8,
            keep_alive: bool,
            body: *ResponseBody,
        ) !void {
            try response_mod.beginResponseBody(conn, status, reason, content_type, keep_alive, body, Ctx.computeDeadlineNs(Ctx.http_request_timeout_ms));
        }

        pub fn closeConnWithStreamReason(loop: anytype, conn: anytype, reason: stream_connection.StreamCloseReason) void {
            if (conn.closed.load(.acquire)) return;
            const http_reason = conn.close_reason orelse Ctx.mapStreamCloseReason(conn, reason);
            conn.close_reason = http_reason;
            conn.deadline_ns = null;
            Ctx.cancelPendingRequests(conn);

            conn.markClosed(false);
            if (metrics_registry.metricsCollector()) |collector| {
                collector.noteConnectionClosed(conn.listener_name, metrics_lib.ListenerCloseReason.fromStreamReason(reason));
            }
            loop.stats.noteClose(http_reason);
            loop.stats.noteConnCloseDetail(.{
                .requests_started = conn.requests_started,
                .keep_alive = conn.request_keep_alive,
                .reading = conn.phase == .reading,
                .buffered_len = Ctx.connBufferedLen(conn),
            }, http_reason);
        }
    };
}
