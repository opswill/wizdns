// src/resources/auto_update.zig - resource auto-refresh scheduling

const std = @import("std");
const types = @import("types.zig");
const sources = @import("source/mod.zig");
const logger = @import("../observability/logger.zig");
const platform = @import("../platform/mod.zig");

const compat_time = platform.compat.time;
const compat_signal = platform.compat.signal;
const SCOPE = "resource.manager";
const INITIAL_REMOTE_REFRESH_DELAY_SECONDS: i64 = 10;
const REMOTE_RETRY_MAX_SECONDS: i64 = 60;
const IDLE_WAIT_SECONDS: i64 = 300;
const OOM_RETRY_WAIT_SECONDS: i64 = 5;

pub fn monotonicSeconds() i64 {
    const secs = compat_time.monotonicNs() / std.time.ns_per_s;
    return @intCast(@max(secs, 1));
}

pub const Context = struct {
    io: std.Io,
    allocator: std.mem.Allocator,
    resources: *std.StringHashMap(*types.Resource),
    resources_mutex: *std.Io.Mutex,
    stop_requested: *std.atomic.Value(bool),
    callback_ctx: *anyopaque,
    waitForWakeOrTimeout: *const fn (*anyopaque, i32) bool,
    loadResource: *const fn (*anyopaque, *types.Resource, bool) anyerror!void,

    fn wait(self: Context, timeout_ms: i32) bool {
        return self.waitForWakeOrTimeout(self.callback_ctx, timeout_ms);
    }

    fn load(self: Context, resource: *types.Resource, force_remote_download: bool) !void {
        return self.loadResource(self.callback_ctx, resource, force_remote_download);
    }

    fn shouldStop(self: Context) bool {
        return self.stop_requested.load(.acquire) or compat_signal.shouldStop();
    }
};

pub fn worker(ctx: Context) void {
    logger.info(SCOPE, "Resource auto-update worker started", .{});

    while (!ctx.shouldStop()) {
        const snapshot = collectSnapshot(ctx) orelse {
            if (waitForNextRound(ctx, OOM_RETRY_WAIT_SECONDS)) break;
            continue;
        };
        defer ctx.allocator.free(snapshot.entries);

        if (waitForNextRound(ctx, snapshot.min_sleep_sec)) break;

        for (snapshot.entries) |resource| {
            if (ctx.shouldStop()) return;
            checkAndUpdate(ctx, resource) catch |err| {
                logger.warn(SCOPE, "Resource update check failed: name={s} error={}", .{ resource.config.name, err });
            };
        }
    }
}

const Snapshot = struct {
    entries: []*types.Resource,
    min_sleep_sec: ?i64,
};

fn collectSnapshot(ctx: Context) ?Snapshot {
    const now = monotonicSeconds();
    var min_sleep_sec: ?i64 = null;

    ctx.resources_mutex.lockUncancelable(ctx.io);
    defer ctx.resources_mutex.unlock(ctx.io);

    var iter = ctx.resources.iterator();
    var list = std.ArrayList(*types.Resource).empty;

    while (iter.next()) |entry| {
        const res = entry.value_ptr.*;
        const next_sec = nextCheckSeconds(ctx.io, res, now) orelse continue;
        list.append(ctx.allocator, res) catch {
            logger.warn(SCOPE, "Auto-update worker failed to allocate snapshot (OOM); backing off", .{});
            list.deinit(ctx.allocator);
            return null;
        };
        if (min_sleep_sec == null or next_sec < min_sleep_sec.?) min_sleep_sec = next_sec;
    }

    const entries = list.toOwnedSlice(ctx.allocator) catch {
        logger.warn(SCOPE, "Auto-update worker failed to finalize snapshot (OOM); backing off", .{});
        list.deinit(ctx.allocator);
        return null;
    };

    return .{ .entries = entries, .min_sleep_sec = min_sleep_sec };
}

fn nextCheckSeconds(io: std.Io, resource: *types.Resource, now: i64) ?i64 {
    const interval_sec = resource.auto_update_interval_seconds orelse return null;
    if (interval_sec <= 0) return null;

    resource.mutex.lockSharedUncancelable(io);
    const last_check = resource.last_check;
    const is_pending = resource.pending_immediate_remote_refresh;
    const failed = resource.last_load_failed;
    resource.mutex.unlockShared(io);

    if (last_check <= 0) return 0;

    const retry_interval = if (is_pending)
        @min(interval_sec, INITIAL_REMOTE_REFRESH_DELAY_SECONDS)
    else switch (resource.config.source) {
        .remote => if (failed) @min(interval_sec, REMOTE_RETRY_MAX_SECONDS) else interval_sec,
        else => interval_sec,
    };
    const elapsed = if (now >= last_check) now - last_check else 0;
    const remaining = retry_interval - elapsed;
    return if (remaining > 0) remaining else 0;
}

fn waitForNextRound(ctx: Context, min_sleep_sec: ?i64) bool {
    const sleep_sec = min_sleep_sec orelse IDLE_WAIT_SECONDS;
    const max_sleep_sec = @divFloor(@as(i64, std.math.maxInt(i32)), std.time.ms_per_s);
    const sleep_ms_i64 = std.math.clamp(sleep_sec, 0, max_sleep_sec) * std.time.ms_per_s;
    return ctx.wait(@intCast(sleep_ms_i64));
}

fn checkAndUpdate(ctx: Context, resource: *types.Resource) !void {
    const now = monotonicSeconds();

    switch (resource.config.source) {
        .remote => {
            resource.mutex.lockSharedUncancelable(ctx.io);
            const should_force_refresh = resource.pending_immediate_remote_refresh;
            resource.mutex.unlockShared(ctx.io);

            if ((nextCheckSeconds(ctx.io, resource, now) orelse return) <= 0) {
                if (should_force_refresh) {
                    logger.info(SCOPE, "Resource '{s}' running initial forced remote refresh", .{resource.config.name});
                } else {
                    logger.debug(SCOPE, "Resource '{s}' due for remote refresh", .{resource.config.name});
                }
                try ctx.load(resource, true);
            }
        },
        .local => |src| {
            if (src.auto_reload) {
                const interval = resource.auto_update_interval_seconds orelse return;
                resource.mutex.lockUncancelable(ctx.io);
                const elapsed = if (resource.last_check <= 0) interval else if (now >= resource.last_check) now - resource.last_check else 0;
                if (elapsed < interval) {
                    resource.mutex.unlock(ctx.io);
                    return;
                }
                resource.last_check = now;
                resource.mutex.unlock(ctx.io);

                const current_identity = sources.local.getIdentity(ctx.io, src) catch |err| {
                    logger.warn(SCOPE, "Failed to stat local resource: resource={s} path={s} error={s}", .{ resource.config.name, src.path, @errorName(err) });
                    return;
                };
                resource.mutex.lockSharedUncancelable(ctx.io);
                const last_source_identity = resource.last_source_identity;
                resource.mutex.unlockShared(ctx.io);
                if (last_source_identity == null or !last_source_identity.?.eql(current_identity)) {
                    logger.info(SCOPE, "Local resource file changed: {s}", .{src.path});
                    try ctx.load(resource, false);
                }
            }
        },
        .@"inline" => {},
    }
}
