// rules/logging.zig - request-id aware rule engine logging helpers
const logger = @import("../observability/logger.zig");

pub fn debugWithOptionalId(scope: []const u8, request_id: ?[]const u8, comptime fmt: []const u8, args: anytype) void {
    if (request_id) |rid| {
        logger.debugWithId(scope, rid, fmt, args);
    } else {
        logger.debug(scope, fmt, args);
    }
}

pub fn errWithOptionalId(scope: []const u8, request_id: ?[]const u8, comptime fmt: []const u8, args: anytype) void {
    if (request_id) |rid| {
        logger.errWithId(scope, rid, fmt, args);
    } else {
        logger.err(scope, fmt, args);
    }
}
