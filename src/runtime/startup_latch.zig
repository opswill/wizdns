// runtime/startup_latch.zig - 启动阶段通用初始化与资源检查

const std = @import("std");
const logger = @import("../observability/logger.zig");
const platform = @import("../platform/mod.zig");

const dns_resolve = platform.compat.dns_resolve;
const compat_poll = platform.compat.poll;
const compat_time = platform.compat.time;
const compat_wakeup = platform.compat.wakeup;

pub const DEFAULT_WAIT_TIMEOUT_MS: u64 = 15_000;

/// 统一的启动同步器：
/// - 子线程通过 markReady/markFailed 上报状态。
/// - 等待方通过 wakeup socket 阻塞等待，避免固定 sleep 轮询。
pub const StartupLatch = struct {
    ready_count: std.atomic.Value(usize) = std.atomic.Value(usize).init(0),
    failed_count: std.atomic.Value(usize) = std.atomic.Value(usize).init(0),
    wakeup: compat_wakeup.WakeupSocket,

    pub fn init() !StartupLatch {
        return .{
            .wakeup = try compat_wakeup.WakeupSocket.init(),
        };
    }

    pub fn deinit(self: *StartupLatch) void {
        self.wakeup.deinit();
    }

    pub fn markReady(self: *StartupLatch) void {
        _ = self.ready_count.fetchAdd(1, .release);
        self.wakeup.trigger();
    }

    pub fn markFailed(self: *StartupLatch) void {
        _ = self.failed_count.fetchAdd(1, .release);
        self.wakeup.trigger();
    }

    pub fn waitForCount(self: *StartupLatch, total: usize, timeout_ms: u64) !void {
        const start_ns = compat_time.monotonicNs();

        while (true) {
            const ready_count = self.ready_count.load(.acquire);
            if (self.failed_count.load(.acquire) != 0) {
                return error.ListenerStartupFailed;
            }
            if (ready_count >= total) return;

            const elapsed_ms: u64 = (compat_time.monotonicNs() -| start_ns) / std.time.ns_per_ms;
            if (elapsed_ms >= timeout_ms) {
                return error.ListenerStartupTimeout;
            }

            const remain_ms: i32 = @intCast(@min(timeout_ms - elapsed_ms, @as(u64, std.math.maxInt(i32))));
            var fds = [_]compat_poll.pollfd{.{
                .fd = self.wakeup.recv_sock,
                .events = @intCast(compat_poll.POLL.IN),
                .revents = 0,
            }};
            const ready = compat_poll.poll(&fds, remain_ms) catch |err| {
                if (err == error.Interrupted) continue;
                return err;
            };
            if (ready != 0 and compat_poll.hasError(fds[0].revents)) {
                return error.ListenerStartupPollFailed;
            }
            const input_mask: compat_poll.Revents = @intCast(compat_poll.POLL.IN);
            if (ready != 0 and (fds[0].revents & input_mask) != 0) {
                try self.wakeup.drain();
            }
        }
    }
};

/// 统一的监听器启动通知与日志输出。
pub fn notifyReady(
    scope: []const u8,
    startup_latch: *StartupLatch,
    protocol_label: []const u8,
    addr: dns_resolve.Address,
    listener_name: []const u8,
) void {
    var addr_buf: [dns_resolve.address_text_max_len]u8 = undefined;
    const addr_str = dns_resolve.formatAddress(&addr_buf, &addr) catch "<unknown>";

    // 启动阶段不需要 request_id；request_id 主要用于追踪单个请求链路的日志。
    logger.info(scope, "监听器已启动: protocol={s} addr={s} name={s}", .{ protocol_label, addr_str, listener_name });
    startup_latch.markReady();
}
