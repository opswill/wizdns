// DoQ stream request parsing and async query submission.

const query_operation = @import("../../query/operation.zig");
const upstream_operation = @import("../../upstream/async_operation.zig");
const logger = @import("../../observability/logger.zig");
const platform = @import("../../platform/mod.zig");
const runtime_common = @import("../../runtime/listener/mod.zig");
const quic_runtime = @import("../../transport/quic/runtime.zig");
const dns_framing = @import("../../wire/dns/mod.zig").framing;
const doq_wire = @import("../../wire/mod.zig").doq;

const dns_resolve = platform.compat.dns_resolve;
const ngtcp2 = platform.bindings.quic;

pub const MessageParseError = error{
    EmptyMessage,
    MessageTooLarge,
    TruncatedMessage,
    TrailingData,
};

pub fn bufferedMessageLength(buffer: []const u8) MessageParseError!?usize {
    if (buffer.len < dns_framing.LENGTH_PREFIX_BYTES) return null;
    const msg_len = dns_framing.readLengthPrefix(buffer[0..dns_framing.LENGTH_PREFIX_BYTES]) catch return error.EmptyMessage;
    if (msg_len == 0) return error.EmptyMessage;

    const total_len = dns_framing.LENGTH_PREFIX_BYTES + msg_len;
    if (buffer.len < total_len) return null;
    if (buffer.len > total_len) return error.TrailingData;
    return msg_len;
}

pub fn finishedMessageLength(buffer: []const u8, fin: bool) MessageParseError!?usize {
    const msg_len = try bufferedMessageLength(buffer);
    if (!fin) return null;
    return msg_len orelse error.TruncatedMessage;
}

pub fn Handler(comptime Ctx: type) type {
    return struct {
        pub fn recvStreamData(conn: anytype, stream_id: i64, data: []const u8, fin: bool) !void {
            const st = conn.streams.get(stream_id) orelse return;
            if (st.responded or st.processing) return;
            if (data.len > dns_framing.MAX_FRAMED_MESSAGE_BYTES -| st.in_buf.items.len) {
                rejectMalformedStream(conn, st, stream_id, error.MessageTooLarge);
                return;
            }
            try st.in_buf.appendSlice(conn.allocator, data);

            const msg_len = finishedMessageLength(st.in_buf.items, fin) catch |err| {
                rejectMalformedStream(conn, st, stream_id, err);
                return;
            } orelse return;

            var request_id: [8]u8 = undefined;
            logger.generateRequestId(&request_id);
            conn.stats.requests_total += 1;
            st.request_id = request_id;
            st.query_len = msg_len;
            const source_addr: dns_resolve.Address = .{ .storage = conn.remote_addr, .len = conn.remote_len };
            const query = st.in_buf.items[dns_framing.LENGTH_PREFIX_BYTES .. dns_framing.LENGTH_PREFIX_BYTES + st.query_len];
            conn.tryStartPendingJob() catch {
                emitLocalServfail(conn, st, request_id, query);
                return;
            };
            st.receiver = conn.result_ctx.results.reserveReceiver() catch {
                conn.finishPendingJob();
                emitLocalServfail(conn, st, request_id, query);
                return;
            };
            st.processing = true;
            var direct_result = st.operation.startAndSubmitForwardOnly(.{
                .dispatcher = conn.dispatcher,
                .target = conn.dispatcher.upstream,
                .query_packet = query,
                .request_id = request_id,
                .listener_name = conn.listener_name,
                .source_addr = source_addr,
                .transport_profile = .stream,
                .allocator = conn.allocator,
                .completion_ctx = @ptrCast(st),
                .completion_fn = onDirectUpstreamCompletion,
            }) catch |err| {
                logger.errWithId(Ctx.scope, &request_id, "启动直接异步查询失败: protocol=doq error={s}", .{@errorName(err)});
                emitInlineFailure(conn, st, request_id);
                return;
            };

            switch (direct_result) {
                .submitted => return,
                .ready => |*step| {
                    emitInlineStep(conn, st, request_id, step);
                    return;
                },
            }
        }

        fn rejectMalformedStream(conn: anytype, st: *Ctx.StreamState, stream_id: i64, err: MessageParseError) void {
            logger.debug(Ctx.scope, "stream payload 无效: protocol=doq stream_id={d} error={s} bytes={d}", .{ stream_id, @errorName(err), st.in_buf.items.len });
            st.in_buf.clearRetainingCapacity();
            st.responded = true;
            const read_rv = ngtcp2.conn_shutdown_stream_read(conn.conn, 0, stream_id, doq_wire.PROTOCOL_ERROR);
            quic_runtime.checkStreamOperationResult(read_rv, .quic) catch {
                logger.warn(Ctx.scope, "关闭非法 DoQ stream 读侧失败: stream_id={d} error={s}", .{ stream_id, quic_runtime.ngtcp2StrError(read_rv) });
                conn.markClosed();
                return;
            };
            const write_rv = ngtcp2.conn_shutdown_stream_write(conn.conn, 0, stream_id, doq_wire.PROTOCOL_ERROR);
            quic_runtime.checkStreamOperationResult(write_rv, .quic) catch {
                logger.warn(Ctx.scope, "关闭非法 DoQ stream 写侧失败: stream_id={d} error={s}", .{ stream_id, quic_runtime.ngtcp2StrError(write_rv) });
                conn.markClosed();
                return;
            };
            conn.requestFlush();
        }

        fn onDirectUpstreamCompletion(ctx_ptr: *anyopaque, generation: u64, completion: upstream_operation.UpstreamCompletion) void {
            // Forward raw upstream completion to the QUIC listener thread so resumeUpstream
            // and continuation submitPendingUpstream never re-enter the upstream owner thread.
            const st: *Ctx.StreamState = @ptrCast(@alignCast(ctx_ptr));
            const conn: *Ctx.Connection = @ptrCast(@alignCast(st.conn));
            const request_id = st.request_id orelse @as([8]u8, @splat(0));
            Ctx.emitCompletion(conn, st, request_id, generation, completion);
        }

        fn emitInlineStep(conn: *Ctx.Connection, st: *Ctx.StreamState, request_id: [8]u8, step: *query_operation.StepResult) void {
            defer step.deinit();
            switch (step.*) {
                .final_response => |*resp| emitInlineBody(conn, st, request_id, &resp.body),
                .drop => emitInlineDrop(conn, st, request_id),
                .failed => |err| {
                    logger.errWithId(Ctx.scope, &request_id, "直接异步查询失败: protocol=doq error={s}", .{@errorName(err)});
                    emitInlineFailure(conn, st, request_id);
                },
                .pending_upstream => unreachable,
            }
        }

        fn finishInlineResult(conn: *Ctx.Connection, st: *Ctx.StreamState) void {
            var receiver = st.receiver.?;
            st.receiver = null;
            const ticket = receiver.ticket;
            receiver.deinit();
            conn.result_ctx.results.abandon(ticket) catch platform.compat.process.terminateFailure();
            conn.finishPendingJob();
            st.processing = false;
            if (st.close_pending and !st.processing and !st.out_ready) {
                conn.removeStream(st.stream_id);
            }
        }

        fn emitInlineBody(conn: *Ctx.Connection, st: *Ctx.StreamState, request_id: [8]u8, body: anytype) void {
            defer finishInlineResult(conn, st);
            if (body.slice().len == 0) {
                if (!conn.closed) {
                    logger.warnWithId(Ctx.scope, &request_id, "上游返回空响应: protocol=doq stream_id={d} action=drop_stream", .{st.stream_id});
                    conn.dropStream(st.stream_id) catch |err| {
                        logger.warnWithId(Ctx.scope, &request_id, "关闭空响应 stream 失败: protocol=doq stream_id={d} error={s}", .{ st.stream_id, @errorName(err) });
                    };
                }
                return;
            }

            if (conn.closed) return;
            conn.queueResponseBody(st, body) catch |err| {
                logger.warnWithId(Ctx.scope, &request_id, "提交 DoQ 响应失败: protocol=doq stream_id={d} error={s} action=drop_stream", .{ st.stream_id, @errorName(err) });
                conn.dropStream(st.stream_id) catch |drop_err| {
                    logger.warnWithId(Ctx.scope, &request_id, "关闭失败响应 stream 失败: protocol=doq stream_id={d} error={s}", .{ st.stream_id, @errorName(drop_err) });
                };
                return;
            };
            conn.requestFlush();
        }

        fn emitInlineDrop(conn: *Ctx.Connection, st: *Ctx.StreamState, request_id: [8]u8) void {
            defer finishInlineResult(conn, st);
            if (conn.closed) return;
            conn.dropStream(st.stream_id) catch |err| {
                logger.warnWithId(Ctx.scope, &request_id, "关闭 DROP stream 失败: protocol=doq error={s}", .{@errorName(err)});
            };
        }

        fn emitInlineFailure(conn: *Ctx.Connection, st: *Ctx.StreamState, request_id: [8]u8) void {
            var body = runtime_common.query_result.buildServfailBody(conn.allocator, querySlice(st)) orelse {
                emitInlineDrop(conn, st, request_id);
                return;
            };
            defer body.deinit();
            emitInlineBody(conn, st, request_id, &body);
        }

        fn emitLocalServfail(conn: *Ctx.Connection, st: *Ctx.StreamState, request_id: [8]u8, query: []const u8) void {
            if (conn.closed) return;
            var body = runtime_common.query_result.buildServfailBody(conn.allocator, query) orelse {
                conn.dropStream(st.stream_id) catch |err| {
                    logger.warnWithId(Ctx.scope, &request_id, "关闭 SERVFAIL fallback stream 失败: protocol=doq error={s}", .{@errorName(err)});
                };
                return;
            };
            defer body.deinit();
            conn.queueResponseBody(st, &body) catch |err| {
                logger.warnWithId(Ctx.scope, &request_id, "提交 SERVFAIL 响应失败: protocol=doq stream_id={d} error={s} action=drop_stream", .{ st.stream_id, @errorName(err) });
                conn.dropStream(st.stream_id) catch |drop_err| {
                    logger.warnWithId(Ctx.scope, &request_id, "关闭 SERVFAIL 失败响应 stream 失败: protocol=doq stream_id={d} error={s}", .{ st.stream_id, @errorName(drop_err) });
                };
                return;
            };
            conn.requestFlush();
        }

        fn querySlice(st: *Ctx.StreamState) []const u8 {
            return st.in_buf.items[dns_framing.LENGTH_PREFIX_BYTES .. dns_framing.LENGTH_PREFIX_BYTES + st.query_len];
        }
    };
}
