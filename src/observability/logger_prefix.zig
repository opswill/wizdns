// Timestamp prefix cache for observability logger.

const std = @import("std");
const platform = @import("../platform/mod.zig");

pub const PrefixCache = struct {
    last_epoch_second: i64 = 0,
    len: u8 = 0,
    buf: [64]u8 = undefined,

    pub fn refreshIfNeeded(self: *PrefixCache) void {
        const now_epoch = platform.compat.time.epochSeconds();
        if (self.last_epoch_second != 0 and now_epoch == self.last_epoch_second) return;

        var time_buf: [48]u8 = undefined;
        const formatted = platform.compat.time.formatEpochSecondsLocal(&time_buf, now_epoch) catch {
            // 极端情况下回退为空前缀，避免写线程崩。
            self.len = 0;
            self.last_epoch_second = now_epoch;
            return;
        };

        const s = std.mem.print(&self.buf, "[{s}]", .{formatted}) catch {
            self.len = 0;
            self.last_epoch_second = now_epoch;
            return;
        };
        self.len = @intCast(@min(s.len, self.buf.len));
        self.last_epoch_second = now_epoch;
    }
};
