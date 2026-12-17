// HTTP/1.1 DoH request handling and local response enqueue flow.

const pending_request = @import("pending_request.zig");
const logger = @import("../../../observability/logger.zig");
const runtime_common = @import("../../../runtime/listener/mod.zig");
const ResponseBody = @import("../../../runtime/response_body.zig").ResponseBody;
const platform = @import("../../../platform/mod.zig");
const request_limits = @import("../request_limits.zig");
const request_execute = @import("../request/execute.zig");
const request_types = @import("../request/types.zig");
const response_mod = @import("response.zig");
const response_types = @import("../response/types.zig");

const dns_resolve = platform.compat.dns_resolve;

pub fn Handler(comptime Ctx: type) type {
    return struct {
        pub fn handleRequest(loop: anytype, conn: anytype, req: Ctx.Request) void {
            var request_id: [8]u8 = undefined;
            logger.generateRequestId(&request_id);
            if (logger.wouldLog(.debug)) {
                const path_prefix = req.path[0..@min(req.path.len, request_limits.LOG_PATH_BYTES)];
                var peer_addr_buf: [dns_resolve.address_text_max_len]u8 = undefined;
                const peer_addr_str = runtime_common.peer_log.formatAddressText(&peer_addr_buf, &conn.peer_addr);
                logger.debugWithId(Ctx.scope, &request_id, "收到请求: protocol=http1 peer={s} method={s} path_prefix={s} body_len={d} keep_alive={}", .{ peer_addr_str, req.method, path_prefix, req.body.len, req.keep_alive });
            }

            Ctx.validateDohRequest(req) catch |err| {
                logger.warnWithId(Ctx.scope, &request_id, "HTTP/1.1 DoH 请求校验失败: error={s}", .{@errorName(err)});
                const resp = Ctx.requestErrorResponse(err);
                var body = response_types.textError(resp.status, resp.body);
                defer body.deinit();
                enqueueLocalResponse(loop, conn, request_id, req.consumed_len, true, false, resp.status, body.content_type, ResponseBody.borrowed(resp.body), .bad_request);
                return;
            };

            const keep_alive = req.keep_alive;
            loop.runtime.tryAdmitInflightQuery() catch {
                const busy = response_types.busy();
                enqueueLocalResponse(loop, conn, request_id, req.consumed_len, true, false, busy.status, busy.content_type, busy.body, .queue_full);
                return;
            };

            const pending = Ctx.createPendingRequest(conn, request_id, keep_alive) catch {
                loop.runtime.finishInflightQuery();
                const busy = response_types.busy();
                enqueueLocalResponse(loop, conn, request_id, req.consumed_len, true, false, busy.status, busy.content_type, busy.body, .queue_full);
                return;
            };
            Ctx.appendPendingRequest(conn, pending) catch {
                pending.deinit();
                conn.allocator.destroy(pending);
                loop.runtime.finishInflightQuery();
                const busy = response_types.busy();
                enqueueLocalResponse(loop, conn, request_id, req.consumed_len, true, false, busy.status, busy.content_type, busy.body, .queue_full);
                return;
            };

            pending.receiver = loop.results.reserveReceiver() catch {
                loop.runtime.runtime_metrics.noteAdmissionRejectedResultQueue();
                _ = Ctx.popTailPendingRequest(conn);
                pending.deinit();
                conn.allocator.destroy(pending);
                loop.runtime.finishInflightQuery();
                const busy = response_types.busy();
                enqueueLocalResponse(loop, conn, request_id, req.consumed_len, true, false, busy.status, busy.content_type, busy.body, .queue_full);
                return;
            };

            _ = conn.query_refs.fetchAdd(1, .acq_rel);

            var inline_ctx = Ctx.InlineResultCtx{
                .conn = conn,
                .request = pending,
            };

            const result = request_execute.execute(.{
                .allocator = conn.allocator,
                .dispatcher = conn.dispatcher,
                .listener_name = conn.listener_name,
                .source_addr = conn.peer_addr,
                .request_id = request_id,
                .request = .{
                    .protocol = .http1,
                    .method = request_types.HttpMethod.fromSlice(req.method),
                    .path = req.path,
                    .content_type = req.content_type,
                    .body = req.body,
                },
                .cancel_flag = pending.cancel_requested,
                .post_ownership = .allocator_owned,
                .get_decode_scratch = pending.get_decode_inline[0..],
                .callback_context = @ptrCast(pending),
                .upstream_completion_callback = Ctx.AsyncSubmitCtx.onUpstreamCompletion,
                .inline_callback_context = @ptrCast(&inline_ctx),
                .inline_result_callback = Ctx.onInlineResult,
            });

            switch (result) {
                .submitted => {},
                .local_response => |response_in| {
                    var response = response_in;
                    defer response.deinit();
                    pending_request.abandonReceiver(loop, pending);
                    _ = Ctx.popTailPendingRequest(conn);
                    pending.deinit();
                    conn.allocator.destroy(pending);
                    _ = conn.query_refs.fetchSub(1, .acq_rel);
                    loop.runtime.finishInflightQuery();
                    if (response.status == 503) loop.stats.queue_full += 1;
                    const close_reason: Ctx.CloseReason = if (response.status >= 500) .queue_full else .bad_request;
                    enqueueLocalResponse(loop, conn, request_id, req.consumed_len, true, false, response.status, response.content_type, ResponseBody.moveFrom(&response.body), close_reason);
                    return;
                },
            }

            Ctx.consumeRequest(conn, req.consumed_len);
            conn.requests_started += 1;
            loop.stats.noteRequest(keep_alive);

            if (inline_ctx.event) |*event_slot| {
                const event = event_slot.*;
                inline_ctx.event = null;
                pending_request.abandonReceiver(loop, pending);
                Ctx.applyAsyncResult(loop, conn, event);
                return;
            }

            conn.phase = .reading;
            conn.wait_io = .read;
            Ctx.updateReadDeadline(conn);
            Ctx.updatePollRegistration(loop, conn) catch Ctx.closeConnection(loop, conn, .internal_error, "更新 HTTP/1.1 流水线状态失败");
        }

        pub fn respondSimpleError(loop: anytype, conn: anytype, consumed_len: usize, keep_alive: bool, status: u16, reason: []const u8, body: []const u8, close_reason: Ctx.CloseReason) void {
            var request_id: [8]u8 = undefined;
            logger.generateRequestId(&request_id);
            _ = reason;
            var response = response_types.textError(status, body);
            defer response.deinit();
            enqueueLocalResponse(loop, conn, request_id, consumed_len, false, keep_alive, status, response.content_type, ResponseBody.borrowed(body), close_reason);
        }

        pub fn enqueueLocalResponse(
            loop: anytype,
            conn: anytype,
            request_id: [8]u8,
            consumed_len: usize,
            count_request: bool,
            keep_alive: bool,
            status: u16,
            content_type: []const u8,
            body: ResponseBody,
            close_reason: Ctx.CloseReason,
        ) void {
            var response_body = body;
            Ctx.consumeRequest(conn, consumed_len);

            if (count_request) {
                conn.requests_started += 1;
                loop.stats.noteRequest(keep_alive);
            }
            if (!keep_alive) {
                conn.close_after_response = true;
            }

            const pending = Ctx.createPendingRequest(conn, request_id, keep_alive) catch {
                if (!Ctx.connHasPendingRequests(conn) and conn.phase != .writing) {
                    conn.close_after_response = true;
                    conn.close_reason = close_reason;
                    Ctx.beginResponseBody(conn, status, response_mod.reasonPhrase(status), content_type, false, &response_body) catch {
                        response_body.deinit();
                        Ctx.closeConnection(loop, conn, Ctx.mapCloseReason(close_reason), "构造本地错误响应失败");
                        return;
                    };
                    Ctx.driveWritable(loop, conn);
                    return;
                }
                response_body.deinit();
                Ctx.closeConnection(loop, conn, Ctx.mapCloseReason(close_reason), "排队本地错误响应失败");
                return;
            };
            pending.response_status = status;
            pending.response_content_type = content_type;
            pending.response_result = .{ .response_body = ResponseBody.moveFrom(&response_body) };
            pending.response_ready = true;

            Ctx.appendPendingRequest(conn, pending) catch {
                pending.deinit();
                conn.allocator.destroy(pending);
                Ctx.closeConnection(loop, conn, Ctx.mapCloseReason(close_reason), "追加本地错误响应失败");
                return;
            };

            Ctx.maybeStartQueuedHeadResponse(loop, conn, "更新 HTTP/1.1 本地响应状态失败");
        }
    };
}
