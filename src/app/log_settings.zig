// src/app/log_settings.zig - application log configuration mapping

const config = @import("../config/mod.zig");
const logger = @import("../observability/logger.zig");

pub const LogSettings = struct {
    enabled: bool,
    level: logger.Level,
    output: ?[]const u8,
    rotate: ?logger.RotateConfig,
};

pub fn resolveLogSettings(g: ?config.types.Global) !LogSettings {
    // 日志默认关闭，只有显式配置 global.log 才启用。
    // 这样可以避免“仅配置 cache 但意外打印日志”的行为。
    if (g) |gg| {
        if (gg.log) |l| {
            const rotate_cfg = if (l.rotate) |r|
                logger.RotateConfig{
                    .max_size_mb = r.max_size,
                    .daily = r.daily,
                    .max_files = r.max_files,
                }
            else
                null;

            return .{
                .enabled = true,
                .level = try logger.Level.fromString(l.level),
                .output = l.output,
                .rotate = rotate_cfg,
            };
        }
    }

    return .{ .enabled = false, .level = .info, .output = null, .rotate = null };
}
