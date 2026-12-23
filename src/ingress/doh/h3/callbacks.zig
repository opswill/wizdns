// DoH3 nghttp3/ngtcp2 callback handlers.

const std = @import("std");
const logger = @import("../../../observability/logger.zig");
const quic_runtime = @import("../../../transport/quic/runtime.zig");
const platform = @import("../../../platform/mod.zig");
const callback_guards = @import("../../quic/callback_guards.zig");
const adapter = @import("adapter.zig");

const ngtcp2 = platform.bindings.quic;
const nghttp3 = platform.bindings.http3;
const SCOPE = "listener.doh3";

fn isMissingQuicStreamOk(rv: c_int) bool {
    return rv == 0 or rv == ngtcp2.c.NGTCP2_ERR_STREAM_NOT_FOUND;
}

fn isMissingH3StreamOk(rv: c_int) bool {
    return rv == 0 or rv == nghttp3.c.NGHTTP3_ERR_STREAM_NOT_FOUND;
}

pub fn Handlers(comptime Connection: type) type {
    return struct {
        pub fn http3RecvHeaderCallback(
            conn: ?*nghttp3.Connection,
            stream_id: i64,
            token: i32,
            name: ?*nghttp3.c.nghttp3_rcbuf,
            value: ?*nghttp3.c.nghttp3_rcbuf,
            flags: u8,
            user_data: ?*anyopaque,
            stream_user_data: ?*anyopaque,
        ) callconv(.c) c_int {
            _ = token;
            _ = flags;
            _ = stream_user_data;
            const self = callback_guards.connectionFromUserData(SCOPE, "doh3", Connection, user_data, "http3RecvHeaderCallback") orelse return nghttp3.c.NGHTTP3_ERR_CALLBACK_FAILURE;
            _ = conn orelse return nghttp3.c.NGHTTP3_ERR_CALLBACK_FAILURE;
            const st = self.ensureStreamState(stream_id) catch |err| {
                if (err == error.CapacityExceeded) {
                    self.rejectStreamCapacity(stream_id);
                    return 0;
                }
                return nghttp3.c.NGHTTP3_ERR_CALLBACK_FAILURE;
            };
            if (st.responded) return 0;
            adapter.applyHeader(st, name, value) catch |err| {
                switch (err) {
                    error.TooManyHeaders => self.sendErrorResponse(stream_id, st, 413, "too many headers"),
                    error.HeadersTooLarge => self.sendErrorResponse(stream_id, st, 413, "headers too large"),
                    error.DuplicateHeader => self.sendErrorResponse(stream_id, st, 400, "duplicate request header"),
                    error.OutOfMemory => return nghttp3.c.NGHTTP3_ERR_CALLBACK_FAILURE,
                }
                return 0;
            };
            return 0;
        }

        pub fn http3RecvDataCallback(
            conn: ?*nghttp3.Connection,
            stream_id: i64,
            data: [*c]const u8,
            datalen: usize,
            user_data: ?*anyopaque,
            stream_user_data: ?*anyopaque,
        ) callconv(.c) c_int {
            _ = stream_user_data;
            const self = callback_guards.connectionFromUserData(SCOPE, "doh3", Connection, user_data, "http3RecvDataCallback") orelse return nghttp3.c.NGHTTP3_ERR_CALLBACK_FAILURE;
            _ = conn orelse return nghttp3.c.NGHTTP3_ERR_CALLBACK_FAILURE;
            const payload = callback_guards.payloadSlice(SCOPE, "doh3", data, datalen, "http3RecvDataCallback", stream_id) orelse return nghttp3.c.NGHTTP3_ERR_CALLBACK_FAILURE;
            // Consumed DATA restores connection credit even when this stream is rejected.
            _ = ngtcp2.c.ngtcp2_conn_extend_max_stream_offset(self.conn, stream_id, datalen);
            _ = ngtcp2.c.ngtcp2_conn_extend_max_offset(self.conn, datalen);
            const st = self.ensureStreamState(stream_id) catch |err| {
                if (err == error.CapacityExceeded) {
                    self.rejectStreamCapacity(stream_id);
                    return 0;
                }
                return nghttp3.c.NGHTTP3_ERR_CALLBACK_FAILURE;
            };
            if (st.responded) return 0;
            st.appendBody(payload) catch |err| {
                switch (err) {
                    error.BodyTooLarge => self.sendErrorResponse(stream_id, st, 413, "body too large"),
                    error.OutOfMemory => return nghttp3.c.NGHTTP3_ERR_CALLBACK_FAILURE,
                }
                return 0;
            };
            return 0;
        }

        pub fn http3EndStreamCallback(
            conn: ?*nghttp3.Connection,
            stream_id: i64,
            user_data: ?*anyopaque,
            stream_user_data: ?*anyopaque,
        ) callconv(.c) c_int {
            _ = stream_user_data;
            const self = callback_guards.connectionFromUserData(SCOPE, "doh3", Connection, user_data, "http3EndStreamCallback") orelse return nghttp3.c.NGHTTP3_ERR_CALLBACK_FAILURE;
            _ = conn orelse return nghttp3.c.NGHTTP3_ERR_CALLBACK_FAILURE;
            self.handleRequestEndStream(stream_id) catch |err| {
                if (err == error.CapacityExceeded) {
                    self.rejectStreamCapacity(stream_id);
                    return 0;
                }
                return nghttp3.c.NGHTTP3_ERR_CALLBACK_FAILURE;
            };
            return 0;
        }

        pub fn http3StreamCloseCallback(
            conn: ?*nghttp3.Connection,
            stream_id: i64,
            app_error_code: u64,
            user_data: ?*anyopaque,
            stream_user_data: ?*anyopaque,
        ) callconv(.c) c_int {
            _ = stream_user_data;
            const self = callback_guards.connectionFromUserData(SCOPE, "doh3", Connection, user_data, "http3StreamCloseCallback") orelse return nghttp3.c.NGHTTP3_ERR_CALLBACK_FAILURE;
            _ = conn;
            _ = app_error_code;
            self.removeStreamState(stream_id);
            return 0;
        }

        pub fn http3DeferredConsumeCallback(
            conn: ?*nghttp3.Connection,
            stream_id: i64,
            nconsumed: usize,
            user_data: ?*anyopaque,
            stream_user_data: ?*anyopaque,
        ) callconv(.c) c_int {
            _ = stream_user_data;
            _ = conn;
            const self = callback_guards.connectionFromUserData(SCOPE, "doh3", Connection, user_data, "http3DeferredConsumeCallback") orelse return nghttp3.c.NGHTTP3_ERR_CALLBACK_FAILURE;
            _ = ngtcp2.c.ngtcp2_conn_extend_max_stream_offset(self.conn, stream_id, nconsumed);
            _ = ngtcp2.c.ngtcp2_conn_extend_max_offset(self.conn, nconsumed);
            return 0;
        }

        pub fn http3StopSendingCallback(
            conn: ?*nghttp3.Connection,
            stream_id: i64,
            app_error_code: u64,
            user_data: ?*anyopaque,
            stream_user_data: ?*anyopaque,
        ) callconv(.c) c_int {
            _ = stream_user_data;
            const self = callback_guards.connectionFromUserData(SCOPE, "doh3", Connection, user_data, "http3StopSendingCallback") orelse return nghttp3.c.NGHTTP3_ERR_CALLBACK_FAILURE;
            _ = conn;
            const rv = ngtcp2.conn_shutdown_stream_read(self.conn, 0, stream_id, app_error_code);
            if (isMissingQuicStreamOk(rv)) {
                self.requestFlush();
                return 0;
            }

            logger.warn(SCOPE, "STOP_SENDING 处理失败: protocol=doh3 stream_id={d} error={s}", .{ stream_id, quic_runtime.ngtcp2StrError(rv) });
            return nghttp3.c.NGHTTP3_ERR_CALLBACK_FAILURE;
        }

        pub fn http3ResetStreamCallback(
            conn: ?*nghttp3.Connection,
            stream_id: i64,
            app_error_code: u64,
            user_data: ?*anyopaque,
            stream_user_data: ?*anyopaque,
        ) callconv(.c) c_int {
            _ = stream_user_data;
            const self = callback_guards.connectionFromUserData(SCOPE, "doh3", Connection, user_data, "http3ResetStreamCallback") orelse return nghttp3.c.NGHTTP3_ERR_CALLBACK_FAILURE;
            _ = conn;
            const rv = ngtcp2.conn_shutdown_stream_write(self.conn, 0, stream_id, app_error_code);
            if (isMissingQuicStreamOk(rv)) {
                self.requestFlush();
                return 0;
            }

            logger.warn(SCOPE, "RESET_STREAM 处理失败: protocol=doh3 stream_id={d} error={s}", .{ stream_id, quic_runtime.ngtcp2StrError(rv) });
            return nghttp3.c.NGHTTP3_ERR_CALLBACK_FAILURE;
        }

        pub fn recvStreamDataCallback(
            conn: ?*ngtcp2.Connection,
            flags: u32,
            stream_id: i64,
            offset: u64,
            data: [*c]const u8,
            datalen: usize,
            user_data: ?*anyopaque,
            stream_user_data: ?*anyopaque,
        ) callconv(.c) c_int {
            _ = offset;
            _ = stream_user_data;
            const self = callback_guards.connectionFromUserData(SCOPE, "doh3", Connection, user_data, "recvStreamDataCallback") orelse return ngtcp2.c.NGTCP2_ERR_CALLBACK_FAILURE;
            const fin: c_int = if ((flags & ngtcp2.c.NGTCP2_STREAM_DATA_FLAG_FIN) != 0) 1 else 0;
            const payload = callback_guards.payloadSlice(SCOPE, "doh3", data, datalen, "recvStreamDataCallback", stream_id) orelse return ngtcp2.c.NGTCP2_ERR_CALLBACK_FAILURE;
            const rv = nghttp3.conn_read_stream2(self.h3, stream_id, payload.ptr, payload.len, fin, ngtcp2.timestamp());
            if (rv < 0) {
                const app_err = nghttp3.err_infer_quic_app_error_code(@intCast(rv));
                var ccerr: ngtcp2.c.ngtcp2_ccerr = undefined;
                ngtcp2.c.ngtcp2_ccerr_set_application_error(&ccerr, app_err, null, 0);
                self.close_error = ccerr;
                return ngtcp2.c.NGTCP2_ERR_CALLBACK_FAILURE;
            }
            _ = conn;
            _ = ngtcp2.c.ngtcp2_conn_extend_max_stream_offset(self.conn, stream_id, @intCast(rv));
            _ = ngtcp2.c.ngtcp2_conn_extend_max_offset(self.conn, @intCast(rv));
            return 0;
        }

        pub fn ackedStreamDataOffsetCallback(
            conn: ?*ngtcp2.Connection,
            stream_id: i64,
            offset: u64,
            datalen: u64,
            user_data: ?*anyopaque,
            stream_user_data: ?*anyopaque,
        ) callconv(.c) c_int {
            _ = conn;
            _ = offset;
            _ = stream_user_data;
            const self = callback_guards.connectionFromUserData(SCOPE, "doh3", Connection, user_data, "ackedStreamDataOffsetCallback") orelse return ngtcp2.c.NGTCP2_ERR_CALLBACK_FAILURE;
            const rv = nghttp3.conn_add_ack_offset(self.h3, stream_id, datalen);
            if (isMissingH3StreamOk(rv)) {
                return 0;
            }

            logger.warn(SCOPE, "ACK 偏移同步失败: protocol=doh3 stream_id={d} datalen={d} error={s}", .{ stream_id, datalen, std.mem.span(nghttp3.strerror(rv)) });
            return ngtcp2.c.NGTCP2_ERR_CALLBACK_FAILURE;
        }

        pub fn extendMaxStreamDataCallback(
            conn: ?*ngtcp2.Connection,
            stream_id: i64,
            max_data: u64,
            user_data: ?*anyopaque,
            stream_user_data: ?*anyopaque,
        ) callconv(.c) c_int {
            _ = conn;
            _ = max_data;
            _ = stream_user_data;
            const self = callback_guards.connectionFromUserData(SCOPE, "doh3", Connection, user_data, "extendMaxStreamDataCallback") orelse return ngtcp2.c.NGTCP2_ERR_CALLBACK_FAILURE;
            const rv = nghttp3.conn_unblock_stream(self.h3, stream_id);
            if (isMissingH3StreamOk(rv)) {
                self.requestFlush();
                return 0;
            }

            logger.warn(SCOPE, "stream 解阻塞失败: protocol=doh3 stream_id={d} error={s}", .{ stream_id, std.mem.span(nghttp3.strerror(rv)) });
            return ngtcp2.c.NGTCP2_ERR_CALLBACK_FAILURE;
        }

        pub fn extendMaxRemoteStreamsBidiCallback(
            conn: ?*ngtcp2.Connection,
            max_streams: u64,
            user_data: ?*anyopaque,
        ) callconv(.c) c_int {
            _ = conn;
            const self = callback_guards.connectionFromUserData(SCOPE, "doh3", Connection, user_data, "extendMaxRemoteStreamsBidiCallback") orelse return ngtcp2.c.NGTCP2_ERR_CALLBACK_FAILURE;
            nghttp3.conn_set_max_client_streams_bidi(self.h3, max_streams);
            return 0;
        }

        pub fn quicStreamResetCallback(
            conn: ?*ngtcp2.Connection,
            stream_id: i64,
            final_size: u64,
            app_error_code: u64,
            user_data: ?*anyopaque,
            stream_user_data: ?*anyopaque,
        ) callconv(.c) c_int {
            _ = conn;
            _ = final_size;
            _ = stream_user_data;
            const self = callback_guards.connectionFromUserData(SCOPE, "doh3", Connection, user_data, "quicStreamResetCallback") orelse return ngtcp2.c.NGTCP2_ERR_CALLBACK_FAILURE;
            _ = app_error_code;
            return shutdownRead(self, stream_id, "RESET_STREAM");
        }

        fn shutdownRead(self: *Connection, stream_id: i64, comptime event: []const u8) c_int {
            const rv = nghttp3.conn_shutdown_stream_read(self.h3, stream_id);
            if (isMissingH3StreamOk(rv)) {
                self.requestFlush();
                return 0;
            }

            logger.warn(SCOPE, "QUIC " ++ event ++ " 同步失败: protocol=doh3 stream_id={d} error={s}", .{ stream_id, std.mem.span(nghttp3.strerror(rv)) });
            return ngtcp2.c.NGTCP2_ERR_CALLBACK_FAILURE;
        }

        pub fn quicRecvStopSendingCallback(
            conn: ?*ngtcp2.Connection,
            stream_id: i64,
            app_error_code: u64,
            user_data: ?*anyopaque,
            stream_user_data: ?*anyopaque,
        ) callconv(.c) c_int {
            _ = conn;
            _ = app_error_code;
            _ = stream_user_data;
            const self = callback_guards.connectionFromUserData(SCOPE, "doh3", Connection, user_data, "quicRecvStopSendingCallback") orelse return ngtcp2.c.NGTCP2_ERR_CALLBACK_FAILURE;
            if (self.streams.get(stream_id)) |st| {
                if (st.processing) st.cancelQuery();
            }
            nghttp3.conn_shutdown_stream_write(self.h3, stream_id);
            self.requestFlush();
            return 0;
        }

        pub fn quicStreamStopSendingCallback(
            conn: ?*ngtcp2.Connection,
            stream_id: i64,
            app_error_code: u64,
            user_data: ?*anyopaque,
            stream_user_data: ?*anyopaque,
        ) callconv(.c) c_int {
            _ = conn;
            _ = app_error_code;
            _ = stream_user_data;
            const self = callback_guards.connectionFromUserData(SCOPE, "doh3", Connection, user_data, "quicStreamStopSendingCallback") orelse return ngtcp2.c.NGTCP2_ERR_CALLBACK_FAILURE;
            return shutdownRead(self, stream_id, "STOP_SENDING");
        }

        pub fn streamCloseCallback(
            conn: ?*ngtcp2.Connection,
            flags: u32,
            stream_id: i64,
            app_error_code: u64,
            user_data: ?*anyopaque,
            stream_user_data: ?*anyopaque,
        ) callconv(.c) c_int {
            _ = conn;
            _ = stream_user_data;
            const self = callback_guards.connectionFromUserData(SCOPE, "doh3", Connection, user_data, "streamCloseCallback") orelse return ngtcp2.c.NGTCP2_ERR_CALLBACK_FAILURE;
            const h3_app_error_code = quic_runtime.streamCloseAppErrorCode(flags, app_error_code, nghttp3.c.NGHTTP3_H3_NO_ERROR);

            if (self.streams.get(stream_id)) |st| {
                if (st.processing) st.cancelQuery();
                st.close_pending = true;
            }

            const rv = nghttp3.conn_close_stream(self.h3, stream_id, h3_app_error_code);
            if (rv == nghttp3.c.NGHTTP3_ERR_STREAM_NOT_FOUND) {
                self.removeStreamState(stream_id);
            } else if (rv != 0) {
                logger.warn(SCOPE, "QUIC stream_close 同步失败: protocol=doh3 stream_id={d} error={s}", .{ stream_id, std.mem.span(nghttp3.strerror(rv)) });
                return ngtcp2.c.NGTCP2_ERR_CALLBACK_FAILURE;
            }

            if ((@as(u64, @bitCast(stream_id)) & 0x3) == 0) {
                _ = ngtcp2.c.ngtcp2_conn_extend_max_streams_bidi(self.conn, 1);
                self.requestFlush();
            }
            return 0;
        }

        pub fn recvTxKeyCallback(
            conn: ?*ngtcp2.Connection,
            level: ngtcp2.CryptoLevel,
            user_data: ?*anyopaque,
        ) callconv(.c) c_int {
            _ = conn;
            if (level != ngtcp2.CRYPTO_LEVEL_APPLICATION) return 0;
            const self = callback_guards.connectionFromUserData(SCOPE, "doh3", Connection, user_data, "recvTxKeyCallback") orelse return ngtcp2.c.NGTCP2_ERR_CALLBACK_FAILURE;
            self.maybeSetupHttp3() catch |err| {
                logger.warn(SCOPE, "初始化 H3 失败: protocol=doh3 stage=1rtt error={s}", .{@errorName(err)});
                return ngtcp2.c.NGTCP2_ERR_CALLBACK_FAILURE;
            };
            self.requestFlush();
            return 0;
        }

        pub fn handshakeCompletedCallback(
            conn: ?*ngtcp2.Connection,
            user_data: ?*anyopaque,
        ) callconv(.c) c_int {
            _ = conn;
            const self = callback_guards.connectionFromUserData(SCOPE, "doh3", Connection, user_data, "handshakeCompletedCallback") orelse return ngtcp2.c.NGTCP2_ERR_CALLBACK_FAILURE;
            self.maybeSetupHttp3() catch |err| {
                logger.warn(SCOPE, "握手完成后初始化 H3 失败: protocol=doh3 error={s}", .{@errorName(err)});
                return ngtcp2.c.NGTCP2_ERR_CALLBACK_FAILURE;
            };
            self.requestFlush();
            return 0;
        }
    };
}

pub fn randCallback(dest: [*c]u8, destlen: usize) callconv(.c) void {
    platform.compat.random.bytes(dest[0..destlen]);
}
