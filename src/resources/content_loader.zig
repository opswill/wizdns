// src/resources/content_loader.zig - resource source loading and remote cache fallback

const std = @import("std");
const types = @import("types.zig");
const sources = @import("source/mod.zig");
const remote_cache = @import("source/remote_cache.zig");
const logger = @import("../observability/logger.zig");
const platform = @import("../platform/mod.zig");
const socks5 = @import("../transport/socks5/mod.zig");

const SCOPE = "resource.manager";
const MAX_DOWNLOAD_RETRY_ELAPSED_MS: u64 = 5 * std.time.s_per_min * std.time.ms_per_s;
const RETRY_BASE_DELAY_MS: u64 = 2 * std.time.ms_per_s;
const RETRY_MAX_DELAY_MS: u64 = 16 * std.time.ms_per_s;

const compat_random = platform.compat.random;
const compat_time = platform.compat.time;

/// Owns content and validators until deinit; only downloaded content carries cache_meta.
pub const LoadContentResult = struct {
    content: []u8,
    used_cache: bool,
    not_modified: bool = false,
    local_identity: ?types.LocalFileIdentity = null,
    cache_meta: ?remote_cache.CacheMeta = null,

    pub fn deinit(self: LoadContentResult, allocator: std.mem.Allocator) void {
        allocator.free(self.content);
        if (self.cache_meta) |meta| meta.deinit(allocator);
    }
};

pub const LoadContentContext = struct {
    io: std.Io,
    allocator: std.mem.Allocator,
    stop_requested: *std.atomic.Value(bool),
    bootstrap_proxy_resolver: ?socks5.ProxyAddressResolver,
    callback_ctx: *anyopaque,
    waitForWakeOrTimeout: *const fn (*anyopaque, i32) bool,
    isShuttingDown: *const fn (*anyopaque) bool,

    fn wait(self: LoadContentContext, timeout_ms: i32) bool {
        return self.waitForWakeOrTimeout(self.callback_ctx, timeout_ms);
    }

    fn shuttingDown(self: LoadContentContext) bool {
        return self.isShuttingDown(self.callback_ctx);
    }
};

pub fn loadContent(
    ctx: LoadContentContext,
    resource: *const types.Resource,
    force_remote_download: bool,
    has_ready_snapshot: bool,
) !LoadContentResult {
    const config = resource.config;
    return switch (config.source) {
        .@"inline" => |src| .{
            .content = try sources.inline_source.load(ctx.allocator, src),
            .used_cache = false,
        },
        .local => |src| blk: {
            const loaded = try sources.local.loadWithIdentity(ctx.io, ctx.allocator, src);
            break :blk .{
                .content = loaded.content,
                .used_cache = false,
                .local_identity = loaded.identity,
            };
        },
        .remote => |src| try loadRemoteContent(ctx, config.name, src, resource.remote_timeout_ms.?, force_remote_download, has_ready_snapshot),
    };
}

fn loadRemoteContent(
    ctx: LoadContentContext,
    name: []const u8,
    src: types.RemoteSource,
    timeout_ms: u64,
    force_remote_download: bool,
    has_ready_snapshot: bool,
) !LoadContentResult {
    if (force_remote_download) {
        const result = try downloadRemote(ctx, src, timeout_ms, name, has_ready_snapshot);
        return .{
            .content = result.content,
            .cache_meta = result.cache_meta,
            .used_cache = false,
            .not_modified = result.not_modified,
        };
    }

    if (src.cache_path) |cache_path| {
        if (remote_cache.loadFromCache(
            ctx.io,
            ctx.allocator,
            cache_path,
            name,
            src.url,
        )) |cached| {
            logger.debug(SCOPE, "Using cached resource data: {s}", .{src.url});
            return .{ .content = cached, .used_cache = true };
        } else |err| {
            if (err == error.OutOfMemory) return err;
        }
    }

    const result = try downloadRemote(ctx, src, timeout_ms, name, has_ready_snapshot);
    return .{
        .content = result.content,
        .cache_meta = result.cache_meta,
        .used_cache = false,
        .not_modified = result.not_modified,
    };
}

fn downloadRemote(
    ctx: LoadContentContext,
    src: types.RemoteSource,
    timeout_ms: u64,
    name: []const u8,
    has_ready_snapshot: bool,
) !sources.remote.LoadResult {
    const total_attempts = @as(u64, src.retry) + 1;
    var retry_deadline_ns: ?u64 = null;
    var attempt_index: u64 = 0;
    while (attempt_index < total_attempts) : (attempt_index += 1) {
        if (ctx.shuttingDown()) return error.Interrupted;
        if (sources.remote.loadWithOptions(ctx.io, ctx.allocator, src, timeout_ms, name, ctx.bootstrap_proxy_resolver, .{
            .stop_requested = ctx.stop_requested,
            .has_ready_snapshot = has_ready_snapshot,
        })) |content| {
            return content;
        } else |err| {
            const has_retry_left = attempt_index + 1 < total_attempts and shouldRetryDownloadError(err);
            if (has_retry_left) {
                if (err == error.Interrupted and ctx.shuttingDown()) return err;
                if (retry_deadline_ns == null) retry_deadline_ns = retryDeadlineNs(timeout_ms);
                const wait_ms = retryWaitMs(attempt_index, retry_deadline_ns.?) orelse return err;
                logger.warn(SCOPE, "Download failed, retrying resource '{s}' ({d}/{d}): {s} ({})", .{
                    name,
                    attempt_index + 1,
                    src.retry,
                    src.url,
                    err,
                });
                if (ctx.wait(@intCast(wait_ms))) return error.Interrupted;
            } else {
                return err;
            }
        }
    }
    return error.UnexpectedDownloadRetryState;
}

fn shouldRetryDownloadError(err: anyerror) bool {
    return switch (err) {
        error.OutOfMemory,
        error.RateLimited,
        error.HttpClientError,
        error.ResponseBodyTooLarge,
        error.ResponseHeadersTooLarge,
        error.InvalidResponse,
        error.InvalidContentLength,
        error.InvalidChunkedBody,
        error.UnsupportedScheme,
        error.InsecureRedirect,
        error.UnsupportedContentEncoding,
        error.TooManyHttpRedirects,
        error.HttpRedirectMissingLocation,
        error.UriMissingHost,
        => false,
        else => true,
    };
}

fn retryDeadlineNs(timeout_ms: u64) u64 {
    const budget_ms: u64 = @min(timeout_ms, MAX_DOWNLOAD_RETRY_ELAPSED_MS);
    return compat_time.monotonicNs() +| (budget_ms *| std.time.ns_per_ms);
}

fn retryWaitMs(attempt_index: u64, deadline_ns: u64) ?u64 {
    const now_ns = compat_time.monotonicNs();
    if (now_ns >= deadline_ns) return null;

    const shift: u6 = @intCast(@min(attempt_index, 3));
    const base_ms = @min(RETRY_BASE_DELAY_MS << shift, RETRY_MAX_DELAY_MS);
    const jitter_ms = compat_random.uintLessThan(u64, (base_ms / 3) + 1);
    const delay_ms = base_ms + jitter_ms;
    const remaining_ms = @divTrunc(deadline_ns - now_ns, std.time.ns_per_ms);
    if (remaining_ms == 0) return null;
    return @min(delay_ms, remaining_ms);
}
