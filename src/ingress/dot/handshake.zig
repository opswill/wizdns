// ingress/dot/handshake.zig - DoT TLS handshake state machine

const logger = @import("../../observability/logger.zig");
const runtime_common = @import("../../runtime/listener/mod.zig");
const stream_io = @import("../../transport/io/stream.zig");

pub fn Handler(comptime Cfg: type) type {
    return struct {
        pub fn driveHandshake(poller: *Cfg.Poller, conn: *Cfg.Conn, continue_after_success: bool) !void {
            conn.tls_session.accept() catch |err| {
                if (err == error.WouldBlockRead) {
                    conn.setReadInterest();
                    Cfg.updatePollRegistration(poller, conn) catch Cfg.closeConnection(poller, conn, .internal_error, "更新握手读事件失败");
                    return error.HandshakePending;
                }
                if (err == error.WouldBlockWrite) {
                    conn.setWriteInterest();
                    Cfg.updatePollRegistration(poller, conn) catch Cfg.closeConnection(poller, conn, .internal_error, "更新握手写事件失败");
                    return error.HandshakePending;
                }
                if (logger.wouldLog(.warn)) {
                    var peer_addr_buf: [Cfg.Address.address_text_max_len]u8 = undefined;
                    const peer_addr_str = runtime_common.peer_log.formatAddressText(&peer_addr_buf, &conn.peer_addr);
                    logger.warn(Cfg.scope, "TLS 握手失败: protocol=dot peer={s} error={s}", .{ peer_addr_str, @errorName(err) });
                }
                Cfg.closeConnection(poller, conn, .protocol_error, "TLS 握手失败");
                return error.HandshakeFailed;
            };

            conn.handshake_done = true;
            conn.phase = .reading_len;
            conn.deadline_ns = runtime_common.deadline.afterMs(stream_io.LISTENER_IDLE_TIMEOUT_MS);
            conn.setReadInterest();
            runtime_common.peer_log.logConnectionOpened(Cfg.scope, "DoT/TLS", conn.peer_addr);
            if (!continue_after_success) {
                Cfg.updatePollRegistration(poller, conn) catch {
                    Cfg.closeConnection(poller, conn, .internal_error, "更新握手完成读事件失败");
                    return error.HandshakeFailed;
                };
            }
        }
    };
}
