// HTTP/1.1 DoH request handling and local response enqueue flow.

const pending_request = @import("pending_request.zig");
const logger = @import("../../../observability/logger.zig");
const runtime_common = @import("../../../runtime/listener/mod.zig");
const ResponseBody = @import("../../../runtime/response_body.zig").ResponseBody;
const platform = @import("../../../platform/mod.zig");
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
            const method = request_types.HttpMethod.fromSlice(req.method);
            if (logger.wouldLog(.debug)) {
                var peer_addr_buf: [dns_resolve.address_text_max_len]u8 = undefined;
                const peer_addr_str = runtime_common.peer_log.formatAddressText(&peer_addr_buf, &conn.peer_addr);
                logger.debugWithId(Ctx.scope, &request_id, "收到请求: protocol=http1 peer={s} method={s} path_len={d} body_len={d} keep_alive={}", .{ peer_addr_str, method.asSlice(), req.path.len, req.body.len, req.keep_alive });
            }

            Ctx.validateDohRequest(req) catch |err| {
                logger.warnWithId(Ctx.scope, &request_id, "HTTP/1.1 DoH 请求校验失败: error={s}", .{@errorName(err)});
                const resp = Ctx.requestErrorResponse(err);
                return enqueueLocalResponse(loop, conn, request_id, req.consumed_len, true, response_types.textError(resp.status, resp.body), .protocol_error);
            };

            const keep_alive = req.keep_alive;
            const pending = reservePending(loop, conn, request_id, keep_alive) catch {
                return enqueueLocalResponse(loop, conn, request_id, req.consumed_len, true, response_types.busy(), .queue_full);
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
                    .method = method,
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
                .local_response => |response| {
                    pending_request.abandonReceiver(loop, pending);
                    _ = Ctx.popTailPendingRequest(conn);
                    pending.deinit();
                    conn.allocator.destroy(pending);
                    pending_request.finishPendingRequestQuery(conn);
                    if (response.status == 503) loop.stats.base.queue_full += 1;
                    const close_reason: Ctx.CloseReason = if (response.status >= 500) .queue_full else .protocol_error;
                    enqueueLocalResponse(loop, conn, request_id, req.consumed_len, true, response, close_reason);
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

        fn reservePending(loop: anytype, conn: anytype, request_id: [8]u8, keep_alive: bool) !*Ctx.Pending {
            try loop.runtime.tryAdmitInflightQuery();
            errdefer loop.runtime.finishInflightQuery();

            const pending = try Ctx.createPendingRequest(conn, request_id, keep_alive);
            errdefer {
                pending.deinit();
                conn.allocator.destroy(pending);
            }
            try Ctx.appendPendingRequest(conn, pending);
            errdefer _ = Ctx.popTailPendingRequest(conn);
            pending.receiver = loop.results.reserveReceiver() catch |err| {
                loop.runtime.runtime_metrics.noteAdmissionRejectedResultQueue();
                return err;
            };
            return pending;
        }

        pub fn respondSimpleError(loop: anytype, conn: anytype, status: u16, body: []const u8) void {
            var request_id: [8]u8 = undefined;
            logger.generateRequestId(&request_id);
            enqueueLocalResponse(loop, conn, request_id, 0, false, response_types.textError(status, body), .protocol_error);
        }

        fn enqueueLocalResponse(
            loop: anytype,
            conn: anytype,
            request_id: [8]u8,
            consumed_len: usize,
            count_request: bool,
            response_in: response_types.DoHResponse,
            close_reason: Ctx.CloseReason,
        ) void {
            var response = response_in;
            defer response.deinit();
            Ctx.consumeRequest(conn, consumed_len);
            if (count_request) {
                conn.requests_started += 1;
                loop.stats.noteRequest(false);
            }
            conn.close_after_response = true;

            const pending = Ctx.createPendingRequest(conn, request_id, false) catch {
                if (!Ctx.connHasPendingRequests(conn) and conn.phase != .writing) {
                    conn.close_reason = close_reason;
                    Ctx.beginResponseBody(conn, response.status, response_mod.reasonPhrase(response.status), response.content_type, false, &response.body) catch {
                        Ctx.closeConnection(loop, conn, close_reason, "构造本地错误响应失败");
                        return;
                    };
                    Ctx.driveWritable(loop, conn);
                    return;
                }
                Ctx.closeConnection(loop, conn, close_reason, "排队本地错误响应失败");
                return;
            };
            pending.response_status = response.status;
            pending.response_content_type = response.content_type;
            pending.response_result = .{ .response_body = ResponseBody.moveFrom(&response.body) };
            pending.response_ready = true;

            Ctx.appendPendingRequest(conn, pending) catch {
                pending.deinit();
                conn.allocator.destroy(pending);
                Ctx.closeConnection(loop, conn, close_reason, "追加本地错误响应失败");
                return;
            };

            Ctx.maybeStartQueuedHeadResponse(loop, conn, "更新 HTTP/1.1 本地响应状态失败");
        }
    };
}
