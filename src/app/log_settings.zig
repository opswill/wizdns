// src/app/log_settings.zig - application log configuration mapping

const config = @import("../config/mod.zig");
const logger = @import("../observability/logger.zig");

pub const LogSettings = struct {
    enabled: bool,
    level: logger.Level,
    output: ?[]const u8,
    rotate: ?logger.RotateConfig,
};

pub fn resolveLogSettings(global: ?config.types.Global) !LogSettings {
    const settings = if (global) |cfg| cfg.log else null;
    const log = settings orelse return .{ .enabled = false, .level = .info, .output = null, .rotate = null };
    return .{
        .enabled = true,
        .level = try logger.Level.fromString(log.level),
        .output = log.output,
        .rotate = if (log.rotate) |rotate| .{
            .max_size_mb = rotate.max_size,
            .daily = rotate.daily,
            .max_files = rotate.max_files,
        } else null,
    };
}
