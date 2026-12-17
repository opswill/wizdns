// HTTP/1.1 DoH connection read and write drive flow.

const logger = @import("../../../observability/logger.zig");

pub fn Handler(comptime Ctx: type) type {
    return struct {
        pub fn driveReadable(loop: anytype, conn: anytype) void {
            var steps: usize = 0;
            while (!conn.closed.load(.acquire)) {
                if (conn.phase != .reading) return;

                if (steps >= Ctx.max_read_steps_per_event) {
                    Ctx.deferReady(loop, conn, .read);
                    return;
                }

                if (!Ctx.connCanAcceptMoreRequests(conn)) {
                    Ctx.maybeStartQueuedHeadResponse(loop, conn, "更新 HTTP/1.1 背压状态失败");
                    return;
                }

                const req_opt = Ctx.tryReadRequestNonBlocking(conn) catch |err| switch (err) {
                    error.WouldBlockRead => {
                        conn.wait_io = .read;
                        Ctx.updatePollRegistration(loop, conn) catch Ctx.closeConnection(loop, conn, .internal_error, "更新读事件失败");
                        return;
                    },
                    error.WouldBlockWrite => {
                        conn.wait_io = .write;
                        Ctx.updatePollRegistration(loop, conn) catch Ctx.closeConnection(loop, conn, .internal_error, "更新写事件失败");
                        return;
                    },
                    error.EndOfStream => {
                        Ctx.closeConnection(loop, conn, .peer_eof, "对端 EOF");
                        return;
                    },
                    error.SSLReadFailed => {
                        Ctx.closeConnection(loop, conn, .read_error, "读取失败");
                        return;
                    },
                    else => {
                        const resp = Ctx.requestErrorResponse(err);
                        Ctx.respondSimpleError(loop, conn, 0, false, resp.status, Ctx.reasonPhrase(resp.status), resp.body, .bad_request);
                        return;
                    },
                };

                const req = req_opt orelse {
                    if (Ctx.connHasReadyHeadResponse(conn) and conn.phase != .writing) {
                        if (Ctx.maybeStartHeadResponse(loop, conn)) {
                            driveWritable(loop, conn);
                        }
                    } else {
                        Ctx.updatePollRegistration(loop, conn) catch Ctx.closeConnection(loop, conn, .internal_error, "更新读事件失败");
                    }
                    return;
                };
                Ctx.handleRequest(loop, conn, req);
                steps += 1;
                if (!loop.connections_index.contains(conn)) return;
                if (conn.closed.load(.acquire) or conn.phase == .writing) return;
            }
        }

        pub fn driveWritable(loop: anytype, conn: anytype) void {
            var steps: usize = 0;
            while (!conn.closed.load(.acquire)) {
                if (conn.phase != .writing) return;

                if (steps >= Ctx.max_write_steps_per_event) {
                    Ctx.deferReady(loop, conn, .write);
                    return;
                }

                const completed = Ctx.writeResponseNonBlocking(conn) catch |err| switch (err) {
                    error.WouldBlockRead => {
                        conn.wait_io = .read;
                        Ctx.updatePollRegistration(loop, conn) catch Ctx.closeConnection(loop, conn, .internal_error, "更新读事件失败");
                        return;
                    },
                    error.WouldBlockWrite => {
                        conn.wait_io = .write;
                        Ctx.updatePollRegistration(loop, conn) catch Ctx.closeConnection(loop, conn, .internal_error, "更新写事件失败");
                        return;
                    },
                    else => {
                        Ctx.closeConnection(loop, conn, .write_error, @errorName(err));
                        return;
                    },
                };

                if (!completed) {
                    Ctx.updatePollRegistration(loop, conn) catch Ctx.closeConnection(loop, conn, .internal_error, "继续写响应时更新事件失败");
                    return;
                }
                steps += 1;

                logger.debugWithId(Ctx.scope, &conn.current_request_id, "发送响应: protocol=http1 bytes={d} keep_alive={}", .{ conn.response_body_len, conn.request_keep_alive });
                conn.cleanupResponseBody();
                if (Ctx.popHeadPendingRequest(conn)) |completed_req| {
                    completed_req.deinit();
                    conn.allocator.destroy(completed_req);
                } else if (conn.close_after_response) {
                    // Direct local error fallback wrote without a queued PendingRequest on OOM.
                    Ctx.closeConnection(loop, conn, .completed, "本地错误响应完成");
                    return;
                } else {
                    Ctx.closeConnection(loop, conn, .internal_error, "HTTP/1.1 响应队列为空");
                    return;
                }

                if (!conn.request_keep_alive or (conn.close_after_response and !Ctx.connHasPendingRequests(conn) and !Ctx.connHasInflightRequests(conn))) {
                    Ctx.closeConnection(loop, conn, .completed, "请求完成");
                    return;
                }

                if (Ctx.connHasReadyHeadResponse(conn)) {
                    if (Ctx.maybeStartHeadResponse(loop, conn)) continue;
                    return;
                }

                conn.phase = .reading;
                conn.wait_io = .read;
                Ctx.updateReadDeadline(conn);
                if (Ctx.connHasPendingInput(conn) and !conn.close_after_response) {
                    Ctx.deferReady(loop, conn, .read);
                    return;
                }
                Ctx.updatePollRegistration(loop, conn) catch Ctx.closeConnection(loop, conn, .internal_error, "更新读事件失败");
                return;
            }
        }
    };
}
