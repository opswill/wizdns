// ingress/dns_stream/query_flow.zig - Shared length-prefixed DNS stream query flow
const std = @import("std");

const compat = @import("../../platform/compat/mod.zig");
const logger = @import("../../observability/logger.zig");
const runtime_common = @import("../../runtime/listener/mod.zig");
const response_body_mod = @import("../../runtime/response_body.zig");
const query_operation = @import("../../query/operation.zig");
const upstream_operation = @import("../../upstream/async_operation.zig");
const stream_io = @import("../../transport/io/stream.zig");
const dns_stream_listener = @import("length_prefixed.zig");

const ResponseBody = response_body_mod.ResponseBody;

pub fn Handler(comptime Cfg: type) type {
    return struct {
        pub fn processReadyResults(poller: *Cfg.Poller) void {
            std.debug.assert(poller.result_drain.capacity != 0);
            poller.result_drain.items.len = poller.results.drainTo(poller.result_drain.allocatedSlice());
            for (poller.result_drain.items) |message| {
                const event = switch (message.payload) {
                    .terminal => |event| event,
                    .submit, .cancel => unreachable,
                };
                poller.results.release(message.ticket) catch compat.process.terminateFailure();
                applyEvent(poller, event);
            }
        }

        pub fn submitQuery(poller: *Cfg.Poller, conn: *Cfg.Conn) void {
            const query_storage = conn.query_buf orelse {
                Cfg.closeConnection(poller, conn, .internal_error, "查询缓冲缺失");
                return;
            };
            const query = query_storage[0..conn.query_len];

            poller.runtime.tryAdmitInflightQuery() catch {
                Cfg.closeConnection(poller, conn, .queue_full, "查询容量已满");
                return;
            };

            conn.request_count += 1;
            poller.stats.noteRequest();
            logger.generateRequestId(&conn.current_request_id);

            if (logger.wouldLog(.debug)) {
                var peer_addr_buf: [Cfg.Address.address_text_max_len]u8 = undefined;
                const peer_addr_str = runtime_common.peer_log.formatAddressText(&peer_addr_buf, &conn.peer_addr);
                logger.debugWithId(
                    Cfg.scope,
                    &conn.current_request_id,
                    "收到请求: protocol={s} peer={s} seq={d} query_len={d}",
                    .{ Cfg.protocol_log, peer_addr_str, conn.request_count, query.len },
                );
            }

            var step = conn.operation.startForwardOnly(.{
                .dispatcher = conn.dispatcher,
                .target = conn.dispatcher.upstream,
                .query_packet = query,
                .request_id = conn.current_request_id,
                .listener_name = conn.listener_name,
                .source_addr = conn.peer_addr,
                .transport_profile = .stream,
                .allocator = conn.allocator,
                .completion_ctx = @ptrCast(conn),
                .completion_fn = onDirectUpstreamCompletion,
            }) catch |err| {
                conn.operation.deinit();
                conn.operation = query_operation.Operation.init();
                logger.errWithId(Cfg.scope, &conn.current_request_id, "启动直接异步查询失败: protocol={s} error={s}", .{ Cfg.protocol_log, @errorName(err) });
                deliverFinalResult(poller, conn, buildServfailOrDrop(conn), false);
                return;
            };

            applyDirectStep(poller, conn, &step, false);
        }

        fn onDirectUpstreamCompletion(ctx_ptr: *anyopaque, generation: u64, completion: upstream_operation.UpstreamCompletion) void {
            // Deliver raw upstream completion onto the poller owner thread so resumeUpstream and
            // continuation submitPendingUpstream never re-enter the upstream owner thread.
            const conn: *Cfg.Conn = @ptrCast(@alignCast(ctx_ptr));
            Cfg.appendCompletion(conn, generation, completion);
        }

        fn applyEvent(poller: *Cfg.Poller, event: Cfg.ResultEvent) void {
            if (@hasField(Cfg.ResultEvent, "result")) {
                applyFinalResult(poller, event.conn, event.result, true);
                return;
            }
            const conn = event.conn;
            var step = conn.operation.resumeUpstream(event.generation, event.completion);
            applyDirectStep(poller, conn, &step, true);
        }

        fn applyDirectStep(poller: *Cfg.Poller, conn: *Cfg.Conn, step: *query_operation.StepResult, from_async: bool) void {
            switch (step.*) {
                .final_response => |*resp| {
                    var body = ResponseBody.moveFrom(&resp.body);
                    step.deinit();
                    deliverFinalResult(poller, conn, .{ .response_body = ResponseBody.moveFrom(&body) }, from_async);
                },
                .drop => {
                    step.deinit();
                    deliverFinalResult(poller, conn, .{ .drop = true }, from_async);
                },
                .failed => |err| {
                    step.deinit();
                    if (!conn.closed.load(.acquire)) {
                        logger.errWithId(Cfg.scope, &conn.current_request_id, "直接异步查询失败: protocol={s} error={s}", .{ Cfg.protocol_log, @errorName(err) });
                    }
                    deliverFinalResult(poller, conn, buildServfailOrDrop(conn), from_async);
                },
                .pending_upstream => |pending| {
                    step.* = .drop;
                    if (conn.closed.load(.acquire)) {
                        deliverFinalResult(poller, conn, .{ .drop = true }, from_async);
                        return;
                    }
                    submitPendingOnPoller(poller, conn, pending, from_async);
                },
            }
        }

        fn submitPendingOnPoller(poller: *Cfg.Poller, conn: *Cfg.Conn, pending: query_operation.PendingUpstream, from_async: bool) void {
            conn.receiver = poller.results.reserveReceiver() catch {
                poller.runtime.runtime_metrics.noteAdmissionRejectedResultQueue();
                poller.runtime.finishInflightQuery();
                if (from_async) dns_stream_listener.finishAsyncQueryWait(poller, conn);
                Cfg.closeConnection(poller, conn, .queue_full, "结果接收容量不可用");
                return;
            };
            if (!from_async) {
                if (!dns_stream_listener.beginAsyncQueryWait(poller, conn, Cfg.updatePollRegistration, struct {
                    fn close(owner: *Cfg.Poller, connection: *Cfg.Conn, reason: dns_stream_listener.StreamCloseReason, label: []const u8) void {
                        abandonReceiver(owner, connection);
                        owner.runtime.finishInflightQuery();
                        Cfg.closeConnection(owner, connection, reason, label);
                    }
                }.close)) return;
            }
            conn.operation.submitPendingUpstream(pending) catch |err| {
                abandonReceiver(poller, conn);
                logger.errWithId(Cfg.scope, &conn.current_request_id, "提交直接异步查询失败: protocol={s} error={s}", .{ Cfg.protocol_log, @errorName(err) });
                applyFinalResult(poller, conn, buildServfailOrDrop(conn), from_async);
            };
        }

        fn abandonReceiver(poller: *Cfg.Poller, conn: *Cfg.Conn) void {
            var receiver = conn.receiver orelse return;
            conn.receiver = null;
            const ticket = receiver.ticket;
            receiver.deinit();
            poller.results.abandon(ticket) catch compat.process.terminateFailure();
        }

        fn buildServfailOrDrop(conn: *Cfg.Conn) runtime_common.query_result.QueryResult {
            if (conn.closed.load(.acquire)) return .{ .drop = true };
            const query = if (conn.query_buf) |buf| buf[0..conn.query_len] else &[_]u8{};
            return runtime_common.query_result.buildServfailResponse(conn.allocator, query) orelse .{ .drop = true };
        }

        fn deliverFinalResult(poller: *Cfg.Poller, conn: *Cfg.Conn, result_in: runtime_common.query_result.QueryResult, from_async: bool) void {
            if (from_async) {
                applyFinalResult(poller, conn, result_in, true);
                return;
            }
            poller.runtime.finishInflightQuery();
            var result = result_in;
            if (conn.closed.load(.acquire)) {
                result.deinit();
                return;
            }
            if (result.drop) {
                result.deinit();
                logger.debugWithId(Cfg.scope, &conn.current_request_id, "不发送响应: protocol={s} reason=drop", .{Cfg.protocol_log});
                dns_stream_listener.resumeLengthPrefixedReadAfterDrop(poller, conn, Cfg.updatePollRegistration, Cfg.closeConnection);
                return;
            }
            var body = result.moveBody();
            beginResponse(conn, &body) catch {
                body.deinit();
                result.deinit();
                Cfg.closeConnection(poller, conn, .internal_error, "准备响应失败");
                return;
            };
            // Sync hits (cache/rule reply) leave conn in .writing so the caller's
            // iterative drive loop flushes inline without mutual recursion.
        }

        fn applyFinalResult(poller: *Cfg.Poller, conn: *Cfg.Conn, result_in: runtime_common.query_result.QueryResult, drive_response: bool) void {
            poller.runtime.finishInflightQuery();
            var result = result_in;
            dns_stream_listener.finishAsyncQueryWait(poller, conn);

            if (conn.closed.load(.acquire)) {
                result.deinit();
                Cfg.finalizeClosedConnection(poller, conn);
                return;
            }

            if (result.drop) {
                result.deinit();
                logger.debugWithId(Cfg.scope, &conn.current_request_id, "不发送响应: protocol={s} reason=drop", .{Cfg.protocol_log});
                dns_stream_listener.resumeLengthPrefixedReadAfterDrop(poller, conn, Cfg.updatePollRegistration, Cfg.closeConnection);
                return;
            }

            var body = result.moveBody();
            beginResponse(conn, &body) catch {
                body.deinit();
                result.deinit();
                Cfg.closeConnection(poller, conn, .internal_error, "准备响应失败");
                return;
            };
            // Initial submit failure still owns an async reference, but its caller is already driving.
            if (drive_response) Cfg.driveResponse(poller, conn);
        }

        fn beginResponse(conn: *Cfg.Conn, body: *ResponseBody) !void {
            try dns_stream_listener.beginLengthPrefixedResponseBody(Cfg.Conn, conn, body, runtime_common.deadline.afterMs(stream_io.LISTENER_IDLE_TIMEOUT_MS));
        }
    };
}
