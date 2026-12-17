// Owner event backend diagnostics emitted only when the selected capability state changes.
const std = @import("std");
const BackendInfo = @import("../platform/mod.zig").compat.events.BackendInfo;
const logger = @import("logger.zig");

pub const Tracker = struct {
    last: ?BackendInfo = null,

    /// Owner-thread only. Returns whether a new state was reported; no allocation or ownership transfer.
    pub fn report(self: *Tracker, scope: []const u8, owner: []const u8, id: usize, info: BackendInfo) bool {
        if (self.last) |previous| if (std.meta.eql(previous, info)) return false;
        self.last = info;
        logger.info(scope, "event backend: owner={s} id={d} kind={s} fallback={s} migrating={}", .{
            owner, id, @tagName(info.kind), if (info.fallback_reason) |err| @errorName(err) else "none", info.migrating,
        });
        return true;
    }
};
