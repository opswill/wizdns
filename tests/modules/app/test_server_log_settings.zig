// App server log settings tests.

const std = @import("std");
const ti = @import("wizdns").internals;

const log_settings = ti.app.log_settings;

test "server.resolveLogSettings: omitted global disables logging" {
    const s = try log_settings.resolveLogSettings(null);
    try std.testing.expect(!s.enabled);
    try std.testing.expectEqual(@import("wizdns").observability.logger.Level.info, s.level);
    try std.testing.expect(s.output == null);
}

test "server.resolveLogSettings: omitted global.log disables logging" {
    const cfg_global = @import("wizdns").config.types.Global{ .cache = null, .log = null };
    const s = try log_settings.resolveLogSettings(cfg_global);
    try std.testing.expect(!s.enabled);
}

test "server.resolveLogSettings: configured global.log enables logging" {
    const cfg_global = @import("wizdns").config.types.Global{
        .cache = null,
        .log = .{ .level = "debug", .output = "console" },
    };

    const s = try log_settings.resolveLogSettings(cfg_global);
    try std.testing.expect(s.enabled);
    try std.testing.expectEqual(@import("wizdns").observability.logger.Level.debug, s.level);
    try std.testing.expect(s.output != null);
    try std.testing.expect(std.mem.eql(u8, s.output.?, "console"));
}

test "server.resolveLogSettings: invalid level fails instead of falling back" {
    const cfg_global = @import("wizdns").config.types.Global{
        .cache = null,
        .log = .{
            .level = "not-a-level",
            .output = "dns.log",
            .rotate = .{
                .max_size = 16,
                .daily = true,
                .max_files = 9,
            },
        },
    };

    try std.testing.expectError(error.InvalidLogLevel, log_settings.resolveLogSettings(cfg_global));

    const err_alias = @import("wizdns").config.types.Global{
        .cache = null,
        .log = .{ .level = "err" },
    };
    try std.testing.expectError(error.InvalidLogLevel, log_settings.resolveLogSettings(err_alias));

    const err_valid = @import("wizdns").config.types.Global{
        .cache = null,
        .log = .{ .level = "error" },
    };
    const resolved = try log_settings.resolveLogSettings(err_valid);
    try std.testing.expect(resolved.enabled);
    try std.testing.expectEqual(@import("wizdns").observability.logger.Level.err, resolved.level);
}

test "server.resolveLogSettings: configured log without output keeps null output" {
    const cfg_global = @import("wizdns").config.types.Global{
        .cache = null,
        .log = .{ .level = "warn" },
    };

    const s = try log_settings.resolveLogSettings(cfg_global);
    try std.testing.expect(s.enabled);
    try std.testing.expectEqual(@import("wizdns").observability.logger.Level.warn, s.level);
    try std.testing.expect(s.output == null);
}
