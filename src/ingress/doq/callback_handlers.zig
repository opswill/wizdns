// DoQ ngtcp2 callback handlers.

const logger = @import("../../observability/logger.zig");
const platform = @import("../../platform/mod.zig");
const quic_runtime = @import("../../transport/quic/runtime.zig");
const callback_guards = @import("../quic/callback_guards.zig");

const ngtcp2 = platform.bindings.quic;
const SCOPE = "listener.doq";

pub fn Handlers(comptime Connection: type) type {
    return struct {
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
            _ = conn;
            _ = offset;
            _ = stream_user_data;

            const self = callback_guards.connectionFromUserData(SCOPE, "doq", Connection, user_data, "recvStreamDataCallback") orelse return ngtcp2.c.NGTCP2_ERR_CALLBACK_FAILURE;
            const payload = callback_guards.payloadSlice(SCOPE, "doq", data, datalen, "recvStreamDataCallback", stream_id) orelse return ngtcp2.c.NGTCP2_ERR_CALLBACK_FAILURE;
            const fin = (flags & ngtcp2.c.NGTCP2_STREAM_DATA_FLAG_FIN) != 0;
            self.recvStreamData(stream_id, payload, fin) catch return -1;

            _ = ngtcp2.c.ngtcp2_conn_extend_max_stream_offset(self.conn, stream_id, datalen);
            _ = ngtcp2.c.ngtcp2_conn_extend_max_offset(self.conn, datalen);

            return 0;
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
            _ = flags;
            _ = app_error_code;
            _ = stream_user_data;

            const self = callback_guards.connectionFromUserData(SCOPE, "doq", Connection, user_data, "streamCloseCallback") orelse return ngtcp2.c.NGTCP2_ERR_CALLBACK_FAILURE;
            if (self.streams.get(stream_id)) |st| {
                if (st.processing) {
                    st.operation.cancel();
                    st.close_pending = true;
                } else {
                    self.removeStream(stream_id);
                }
            }

            if ((@as(u64, @bitCast(stream_id)) & 0x3) == 0) {
                _ = ngtcp2.c.ngtcp2_conn_extend_max_streams_bidi(self.conn, 1);
                self.requestFlush();
            }
            return 0;
        }

        pub fn handshakeCompletedCallback(
            conn: ?*ngtcp2.Connection,
            user_data: ?*anyopaque,
        ) callconv(.c) c_int {
            _ = conn;

            const self = callback_guards.connectionFromUserData(SCOPE, "doq", Connection, user_data, "handshakeCompletedCallback") orelse return ngtcp2.c.NGTCP2_ERR_CALLBACK_FAILURE;
            self.requestFlush();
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
            _ = stream_user_data;

            const self = callback_guards.connectionFromUserData(SCOPE, "doq", Connection, user_data, "ackedStreamDataOffsetCallback") orelse return ngtcp2.c.NGTCP2_ERR_CALLBACK_FAILURE;
            const st = self.streams.get(stream_id) orelse return 0;
            if (st.acknowledgeResponse(offset, datalen)) return 0;

            logger.warn(SCOPE, "ACK 偏移无效: protocol=doq stream_id={d} offset={d} datalen={d}", .{ stream_id, offset, datalen });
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
            _ = stream_id;
            _ = max_data;
            _ = stream_user_data;

            const self = callback_guards.connectionFromUserData(SCOPE, "doq", Connection, user_data, "extendMaxStreamDataCallback") orelse return ngtcp2.c.NGTCP2_ERR_CALLBACK_FAILURE;
            self.requestFlush();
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
            _ = app_error_code;
            _ = stream_user_data;

            const self = callback_guards.connectionFromUserData(SCOPE, "doq", Connection, user_data, "quicStreamResetCallback") orelse return ngtcp2.c.NGTCP2_ERR_CALLBACK_FAILURE;
            // A peer RESET only closes the read side. Discard QUIC's outstanding
            // write references before releasing the response or canceling its query.
            self.dropStream(stream_id) catch |err| {
                logger.warn(SCOPE, "关闭 RESET stream 写侧失败: protocol=doq stream_id={d} error={s}", .{ stream_id, @errorName(err) });
                return ngtcp2.c.NGTCP2_ERR_CALLBACK_FAILURE;
            };
            if (self.streams.get(stream_id)) |st| {
                if (st.processing) {
                    st.operation.cancel();
                    st.close_pending = true;
                } else {
                    self.removeStream(stream_id);
                }
            }
            self.requestFlush();
            return 0;
        }

        /// Peer-initiated STOP_SENDING: peer no longer wants the response, so abort write side and cancel in-flight query.
        pub fn quicRecvStopSendingCallback(
            conn: ?*ngtcp2.Connection,
            stream_id: i64,
            app_error_code: u64,
            user_data: ?*anyopaque,
            stream_user_data: ?*anyopaque,
        ) callconv(.c) c_int {
            _ = conn;
            _ = stream_user_data;

            const self = callback_guards.connectionFromUserData(SCOPE, "doq", Connection, user_data, "quicRecvStopSendingCallback") orelse return ngtcp2.c.NGTCP2_ERR_CALLBACK_FAILURE;
            const rv = ngtcp2.conn_shutdown_stream_write(self.conn, 0, stream_id, app_error_code);
            if (rv == 0 or rv == ngtcp2.c.NGTCP2_ERR_STREAM_NOT_FOUND) {
                if (self.streams.get(stream_id)) |st| {
                    if (st.processing) {
                        st.operation.cancel();
                        st.close_pending = true;
                    } else {
                        self.removeStream(stream_id);
                    }
                }
                self.requestFlush();
                return 0;
            }

            logger.warn(SCOPE, "QUIC recv STOP_SENDING 处理失败: protocol=doq stream_id={d} error={s}", .{ stream_id, quic_runtime.ngtcp2StrError(rv) });
            return ngtcp2.c.NGTCP2_ERR_CALLBACK_FAILURE;
        }

        /// Local STOP_SENDING notification: read side is being aborted locally.
        pub fn quicStreamStopSendingCallback(
            conn: ?*ngtcp2.Connection,
            stream_id: i64,
            app_error_code: u64,
            user_data: ?*anyopaque,
            stream_user_data: ?*anyopaque,
        ) callconv(.c) c_int {
            _ = conn;
            _ = stream_id;
            _ = app_error_code;
            _ = user_data;
            _ = stream_user_data;
            return 0;
        }

        pub fn recvTxKeyCallback(
            conn: ?*ngtcp2.Connection,
            level: ngtcp2.CryptoLevel,
            user_data: ?*anyopaque,
        ) callconv(.c) c_int {
            _ = conn;
            if (level != ngtcp2.CRYPTO_LEVEL_APPLICATION) return 0;

            const self = callback_guards.connectionFromUserData(SCOPE, "doq", Connection, user_data, "recvTxKeyCallback") orelse return ngtcp2.c.NGTCP2_ERR_CALLBACK_FAILURE;
            self.requestFlush();
            return 0;
        }
    };
}
