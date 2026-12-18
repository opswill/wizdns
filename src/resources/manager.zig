// Resource lifecycle manager handling loading, hot reloading, and concurrent snapshot lookups.
const std = @import("std");
const types = @import("types.zig");
const auto_update = @import("auto_update.zig");
const content_loader = @import("content_loader.zig");
const remote_cache = @import("source/remote_cache.zig");
const resource_data_builder = @import("format/build_data.zig");
const resource_formats = @import("format/mod.zig");
const snapshot_match = @import("query/snapshot_match.zig");
const dns_packet = @import("../wire/dns/mod.zig");
const metrics_lib = @import("../observability/metrics.zig");
const logger = @import("../observability/logger.zig");
const runtime_threading = @import("../runtime/threading.zig");
const platform = @import("../platform/mod.zig");
const compat_time = platform.compat.time;
const compat_poll = platform.compat.poll;
const compat_signal = platform.compat.signal;
const compat_wakeup = platform.compat.wakeup;
const dns_resolve = platform.compat.dns_resolve;
const socks5 = @import("../transport/socks5/mod.zig");

const SCOPE = "resource.manager";
pub const PolicyEpochBumper = *const fn () u64;

fn managerWaitForWakeOrTimeout(ctx: *anyopaque, timeout_ms: i32) bool {
    const manager: *ResourceManager = @ptrCast(@alignCast(ctx));
    return manager.waitForWakeOrTimeout(timeout_ms);
}

fn managerIsShuttingDown(ctx: *anyopaque) bool {
    const manager: *ResourceManager = @ptrCast(@alignCast(ctx));
    return manager.isShuttingDown();
}

fn managerLoadResource(ctx: *anyopaque, resource: *types.Resource, force_remote_download: bool) anyerror!void {
    const manager: *ResourceManager = @ptrCast(@alignCast(ctx));
    return manager.loadResource(resource, force_remote_download);
}

/// Manages resource registration, background reloads, and thread-safe snapshot queries.
pub const ResourceManager = struct {
    io: std.Io,
    resources: std.StringHashMap(*types.Resource),
    allocator: std.mem.Allocator,
    mutex: std.Io.Mutex,
    frozen: std.atomic.Value(bool),
    stop_requested: std.atomic.Value(bool),
    wakeup: compat_wakeup.WakeupSocket,
    bootstrap_proxy_resolver: ?socks5.ProxyAddressResolver,
    on_snapshot_published: ?PolicyEpochBumper = null,

    pub fn init(io: std.Io, allocator: std.mem.Allocator, bootstrap_proxy_resolver: ?socks5.ProxyAddressResolver) !ResourceManager {
        return .{
            .io = io,
            .resources = std.StringHashMap(*types.Resource).init(allocator),
            .allocator = allocator,
            .mutex = .init,
            .frozen = std.atomic.Value(bool).init(false),
            .stop_requested = std.atomic.Value(bool).init(false),
            .wakeup = try compat_wakeup.WakeupSocket.init(),
            .bootstrap_proxy_resolver = bootstrap_proxy_resolver,
            .on_snapshot_published = null,
        };
    }

    /// Registers a callback invoked under the resource write lock whenever a new snapshot is published.
    pub fn setPolicyEpochBumper(self: *ResourceManager, bumper: PolicyEpochBumper) void {
        self.on_snapshot_published = bumper;
    }

    /// Marks the resource map immutable after startup registration so `getResource()` runs lock-free.
    pub fn freeze(self: *ResourceManager) void {
        self.frozen.store(true, .release);
        var iter = self.resources.valueIterator();
        while (iter.next()) |resource| {
            if (resource.*.pending_cache_cleanup) {
                resource.*.pending_cache_cleanup = false;
                self.cacheCommitted(resource.*);
            }
        }
    }

    fn cacheCommitted(self: *ResourceManager, resource: *types.Resource) void {
        // Registration loads resources one by one; pruning must wait for the complete configuration.
        if (!self.frozen.load(.acquire)) {
            resource.pending_cache_cleanup = true;
            return;
        }
        const path = resource.config.source.remote.cache_path orelse return;
        var active: std.ArrayList(remote_cache.CacheIdentity) = .empty;
        defer active.deinit(self.allocator);
        var iter = self.resources.valueIterator();
        while (iter.next()) |entry| {
            switch (entry.*.config.source) {
                .remote => |source| active.append(self.allocator, .{ .name = entry.*.config.name, .url = source.url }) catch |err| {
                    logger.warn(SCOPE, "Failed to prepare resource cache cleanup: resource={s} error={s}", .{ resource.config.name, @errorName(err) });
                    return;
                },
                else => {},
            }
        }
        remote_cache.pruneUnused(self.io, self.allocator, path, .{ .name = resource.config.name, .url = resource.config.source.remote.url }, active.items) catch |err| {
            logger.warn(SCOPE, "Failed to clean unused resource caches: resource={s} error={s}", .{ resource.config.name, @errorName(err) });
        };
    }

    pub fn deinit(self: *ResourceManager) void {
        self.stop_requested.store(true, .release);

        self.mutex.lockUncancelable(self.io);
        defer self.mutex.unlock(self.io);

        var iter = self.resources.iterator();
        while (iter.next()) |entry| {
            entry.value_ptr.*.deinit();
        }
        self.resources.deinit();
        self.wakeup.deinit();
    }

    fn isShuttingDown(self: *ResourceManager) bool {
        return self.stop_requested.load(.acquire) or platform.compat.signal.shouldStop();
    }

    /// Registers and performs the initial load of a resource before the manager is frozen.
    pub fn addResource(self: *ResourceManager, config: types.ResourceConfig) !void {
        if (self.frozen.load(.acquire)) return error.ResourceManagerFrozen;

        logger.info(SCOPE, "Adding resource: name={s} type={s} format={s}", .{
            config.name,
            @tagName(config.type),
            @tagName(config.format),
        });

        self.mutex.lockUncancelable(self.io);
        if (self.resources.contains(config.name)) {
            self.mutex.unlock(self.io);
            logger.err(SCOPE, "Duplicate resource name: {s}", .{config.name});
            return error.DuplicateResourceName;
        }
        self.mutex.unlock(self.io);

        const resource = try types.Resource.init(self.allocator, config);
        errdefer resource.deinit();

        try self.loadResource(resource, false);

        self.mutex.lockUncancelable(self.io);
        defer self.mutex.unlock(self.io);

        if (self.resources.contains(config.name)) {
            logger.err(SCOPE, "Duplicate resource name: {s}", .{config.name});
            return error.DuplicateResourceName;
        }

        try self.resources.put(config.name, resource);
    }

    fn loadResource(self: *ResourceManager, resource: *types.Resource, force_remote_download: bool) !void {
        resource.mutex.lockUncancelable(self.io);
        const had_ready_data = resource.data != null and resource.status == .ready;
        resource.last_check = auto_update.monotonicSeconds();
        if (!had_ready_data) resource.status = .loading;
        resource.mutex.unlock(self.io);

        const setLoadError = struct {
            fn apply(io: std.Io, res: *types.Resource, has_ready: bool, forced_remote: bool, err: anyerror) void {
                const message = res.allocator.print("Failed to load resource: {}", .{err}) catch null;

                res.mutex.lockUncancelable(io);
                if (!has_ready) {
                    res.status = .error_state;
                }
                res.last_check = auto_update.monotonicSeconds();
                res.last_load_failed = true;
                if (forced_remote) res.pending_immediate_remote_refresh = false;
                const old_error = res.last_error;
                res.last_error = message;
                res.mutex.unlock(io);

                if (old_error) |old| res.allocator.free(old);
                _ = res.update_error_total.fetchAdd(1, .monotonic);
            }
        }.apply;

        const load_context: content_loader.LoadContentContext = .{
            .io = self.io,
            .allocator = self.allocator,
            .stop_requested = &self.stop_requested,
            .bootstrap_proxy_resolver = self.bootstrap_proxy_resolver,
            .callback_ctx = self,
            .waitForWakeOrTimeout = managerWaitForWakeOrTimeout,
            .isShuttingDown = managerIsShuttingDown,
        };
        const load_result = content_loader.loadContent(load_context, resource, force_remote_download, had_ready_data) catch |err| {
            setLoadError(self.io, resource, had_ready_data, force_remote_download, err);
            return err;
        };
        defer load_result.deinit(self.allocator);

        // Fast path: 304 Not Modified with an already-ready in-memory snapshot.
        if (load_result.not_modified and had_ready_data and load_result.content.len == 0) {
            if (load_result.cache_meta) |meta| {
                const source = resource.config.source.remote;
                if (source.cache_path) |path| {
                    if (remote_cache.updateMeta(self.io, self.allocator, path, resource.config.name, source.url, meta.etag, meta.last_modified)) |_| {
                        self.cacheCommitted(resource);
                    } else |err| {
                        logger.warn(SCOPE, "Failed to update 304 cache metadata: resource={s} error={s}", .{ resource.config.name, @errorName(err) });
                    }
                }
            }

            resource.mutex.lockUncancelable(self.io);
            resource.last_update = compat_time.epochSeconds();
            resource.last_check = auto_update.monotonicSeconds();
            resource.last_load_failed = false;
            resource.pending_immediate_remote_refresh = false;
            const old_error = resource.last_error;
            resource.last_error = null;
            resource.mutex.unlock(self.io);

            if (old_error) |old| resource.allocator.free(old);
            _ = resource.update_ok_total.fetchAdd(1, .monotonic);
            return;
        }

        // Commit only content that parsed successfully or equals the ready snapshot.
        var validated = false;
        defer if (validated) {
            if (load_result.cache_meta) |meta| {
                const source = resource.config.source.remote;
                if (source.cache_path) |path| {
                    if (load_result.not_modified) {
                        if (remote_cache.updateMeta(self.io, self.allocator, path, resource.config.name, source.url, meta.etag, meta.last_modified)) |_| {
                            self.cacheCommitted(resource);
                        } else |err| {
                            logger.warn(SCOPE, "Failed to update resource cache metadata: resource={s} error={s}", .{ resource.config.name, @errorName(err) });
                        }
                    } else {
                        if (remote_cache.save(self.io, self.allocator, path, resource.config.name, source.url, load_result.content, meta.etag, meta.last_modified)) |_| {
                            self.cacheCommitted(resource);
                        } else |err| {
                            logger.warn(SCOPE, "Failed to save resource cache: resource={s} error={s}", .{ resource.config.name, @errorName(err) });
                        }
                    }
                }
            }
        };
        const content = load_result.content;

        var hasher = std.hash.Wyhash.init(0);
        hasher.update(content);
        const content_hash = hasher.final();

        const should_mark_pending_on_cached_load = !force_remote_download and load_result.used_cache and switch (resource.config.source) {
            .remote => true,
            else => false,
        };

        resource.mutex.lockSharedUncancelable(self.io);
        const can_skip = resource.data != null and resource.status == .ready and
            resource.last_content_hash != null and resource.last_content_hash.? == content_hash;
        resource.mutex.unlockShared(self.io);
        if (can_skip) {
            validated = true;
            resource.mutex.lockUncancelable(self.io);
            resource.last_update = compat_time.epochSeconds();
            resource.last_check = auto_update.monotonicSeconds();
            resource.last_source_identity = load_result.local_identity;
            resource.last_load_failed = false;
            resource.pending_immediate_remote_refresh = should_mark_pending_on_cached_load;

            const old_error = resource.last_error;
            resource.last_error = null;
            resource.mutex.unlock(self.io);

            if (old_error) |old| resource.allocator.free(old);

            if (should_mark_pending_on_cached_load) {
                logger.info(SCOPE, "Resource '{s}' loaded from local cache; queued initial remote refresh", .{resource.config.name});
            }

            _ = resource.update_ok_total.fetchAdd(1, .monotonic);
            return;
        }

        const build_result = resource_data_builder.fromContent(self.allocator, content, resource.config.format) catch |err| {
            setLoadError(self.io, resource, had_ready_data, force_remote_download, err);
            return err;
        };
        const data = build_result.data;
        validated = true;
        const snapshot_breakdown = data.estimatedBreakdown();
        const snapshot_bytes = snapshot_breakdown.total();

        resource.mutex.lockUncancelable(self.io);

        // The epoch is the publication linearization point: packet lookups miss
        // before the new snapshot becomes visible, while rule evaluation waits
        // on this resource lock and then observes the replacement.
        const new_epoch = if (self.on_snapshot_published) |bump| bump() else 0;
        const old_snapshot_bytes = resource.last_snapshot_bytes;
        var old_data = resource.data;
        const old_error = resource.last_error;

        resource.data = data;
        resource.status = .ready;
        resource.last_update = compat_time.epochSeconds();
        resource.last_check = auto_update.monotonicSeconds();
        resource.last_source_identity = load_result.local_identity;
        resource.last_content_hash = content_hash;
        resource.last_snapshot_bytes = snapshot_bytes;
        resource.last_snapshot_breakdown = snapshot_breakdown;
        resource.last_reload_overlap_bytes = old_snapshot_bytes + snapshot_bytes;
        resource.last_build_peak_bytes = @as(u64, @intCast(content.len)) + resource.last_reload_overlap_bytes;
        resource.last_error = null;
        resource.last_load_failed = false;
        resource.pending_immediate_remote_refresh = should_mark_pending_on_cached_load;
        resource.mutex.unlock(self.io);

        if (old_data) |*old| old.deinit();
        if (old_error) |old| resource.allocator.free(old);

        if (should_mark_pending_on_cached_load) {
            logger.info(SCOPE, "Resource '{s}' loaded from local cache; queued initial remote refresh", .{resource.config.name});
        }

        if (self.on_snapshot_published != null) {
            logger.info(SCOPE, "Resource published: policy_epoch -> {d}", .{new_epoch});
        }

        if (build_result.compiled_to_srs) {
            logger.info(SCOPE, "Resource '{s}' compiled to SRS matcher", .{resource.config.name});
        }

        _ = resource.update_ok_total.fetchAdd(1, .monotonic);
        logger.info(SCOPE, "Resource '{s}' loaded", .{resource.config.name});
    }

    /// Looks up a resource by name; runs lock-free once `freeze()` has been called.
    pub fn getResource(self: *ResourceManager, name: []const u8) ?*types.Resource {
        if (self.frozen.load(.acquire)) {
            return self.resources.get(name);
        }
        self.mutex.lockUncancelable(self.io);
        defer self.mutex.unlock(self.io);

        return self.resources.get(name);
    }

    pub fn snapshotMetrics(self: *ResourceManager, allocator: std.mem.Allocator) ![]metrics_lib.ResourceSnapshot {
        const resources = blk: {
            self.mutex.lockUncancelable(self.io);
            defer self.mutex.unlock(self.io);

            const items = try allocator.alloc(*types.Resource, self.resources.count());
            errdefer allocator.free(items);

            var iter = self.resources.valueIterator();
            var idx: usize = 0;
            while (iter.next()) |resource| : (idx += 1) items[idx] = resource.*;
            break :blk items;
        };
        defer allocator.free(resources);

        const result = try allocator.alloc(metrics_lib.ResourceSnapshot, resources.len);

        for (resources, 0..) |resource, idx| {
            resource.mutex.lockSharedUncancelable(self.io);
            const entries = if (resource.data) |*data| data.entryCount() else 0;
            const memory = resource.last_snapshot_breakdown;
            result[idx] = .{
                .name = resource.config.name,
                .resource_type = @tagName(resource.config.type),
                .format = @tagName(resource.config.format),
                .status = @tagName(resource.status),
                .entries = entries,
                .snapshot_bytes = resource.last_snapshot_bytes,
                .snapshot_container_bytes = memory.container_bytes,
                .snapshot_matcher_core_bytes = memory.matcher_core_bytes,
                .snapshot_matcher_index_bytes = memory.matcher_index_bytes,
                .snapshot_string_bytes = memory.string_bytes,
                .snapshot_regex_bytes = memory.regex_bytes,
                .snapshot_addr_bytes = memory.addr_bytes,
                .snapshot_rule_bytes = memory.rule_bytes,
                .snapshot_lookup_index_bytes = memory.lookup_index_bytes,
                .build_peak_bytes = resource.last_build_peak_bytes,
                .reload_overlap_bytes = resource.last_reload_overlap_bytes,
                .last_update_timestamp = resource.last_update,
                .updates_ok = resource.update_ok_total.load(.monotonic),
                .updates_error = resource.update_error_total.load(.monotonic),
                .pending_remote_refresh = resource.pending_immediate_remote_refresh,
            };
            resource.mutex.unlockShared(self.io);
        }

        return result;
    }

    /// 检查域名是否在资源中，并传播域名和匹配器错误。
    pub fn isDomainInResource(self: *ResourceManager, resource_name: []const u8, domain: []const u8) !bool {
        return snapshot_match.isDomainInResource(self, resource_name, domain);
    }

    /// Checks whether an IP address matches a resource.
    pub fn isAddrInResource(self: *ResourceManager, resource_name: []const u8, addr: dns_resolve.Address) bool {
        return snapshot_match.isAddrInResource(self, resource_name, addr);
    }

    pub const ResourceReplyPacket = union(enum) {
        response: []u8,
        nxdomain,
    };

    /// Builds a DNS reply packet directly from a hosts or zone_file resource while holding the
    /// resource snapshot read lock so borrowed strings remain valid during serialization.
    pub fn buildReplyFromResource(
        self: *ResourceManager,
        resource_name: []const u8,
        query_domain: []const u8,
        qtype: u16,
        query_packet: []const u8,
        flags: dns_packet.ReplyFlags,
        ttl_override: ?u32,
        allocator: std.mem.Allocator,
    ) !ResourceReplyPacket {
        const resource = self.getResource(resource_name) orelse return error.ResourceNotFound;

        resource.mutex.lockSharedUncancelable(self.io);
        defer resource.mutex.unlockShared(self.io);

        if (resource.status != .ready or resource.data == null) return error.ResourceNotReady;

        const QueryType = dns_packet.rr_types.QueryType;
        const response = switch (resource.data.?) {
            .hosts => blk: {
                if (qtype != QueryType.A.toU16() and qtype != QueryType.AAAA.toU16()) {
                    if (resource_formats.hosts.hasMatch(&resource.data.?, query_domain, null)) {
                        break :blk try dns_packet.buildReplyResponse(query_packet, 0, flags, &.{}, &.{}, &.{}, allocator);
                    }
                    return .nxdomain;
                }
                const ip_strs = (try resource_formats.hosts.lookupAll(&resource.data.?, query_domain, qtype, allocator)) orelse {
                    if (resource_formats.hosts.hasMatch(&resource.data.?, query_domain, null)) {
                        break :blk try dns_packet.buildReplyResponse(query_packet, 0, flags, &.{}, &.{}, &.{}, allocator);
                    }
                    return .nxdomain;
                };
                defer allocator.free(ip_strs);
                break :blk try dns_packet.buildHostsResponseWithOptions(
                    query_packet,
                    ip_strs,
                    qtype,
                    flags,
                    ttl_override orelse 600,
                    allocator,
                );
            },
            .zone_file => blk: {
                const zone_records_raw = (try resource_formats.zone_file.lookup(&resource.data.?, query_domain, qtype, allocator)) orelse {
                    if (try resource_formats.zone_file.match(&resource.data.?, query_domain)) {
                        break :blk try dns_packet.buildReplyResponse(query_packet, 0, flags, &.{}, &.{}, &.{}, allocator);
                    }
                    return .nxdomain;
                };
                defer allocator.free(zone_records_raw);

                var kept: usize = 0;
                for (zone_records_raw) |rec| {
                    if (!rec.rtype.isReplySupported()) continue;
                    if (qtype != QueryType.ANY.toU16() and @backingInt(rec.rtype) != qtype and rec.rtype != .CNAME) continue;
                    var out_rec = rec;
                    if (ttl_override) |ttl| out_rec.ttl = ttl;
                    zone_records_raw[kept] = out_rec;
                    kept += 1;
                }
                break :blk try dns_packet.buildReplyResponse(
                    query_packet,
                    0,
                    flags,
                    zone_records_raw[0..kept],
                    &.{},
                    &.{},
                    allocator,
                );
            },
            else => return error.UnsupportedResourceFormat,
        };

        return .{ .response = response };
    }

    /// 检查是否存在需要后台自动更新或重载的资源。
    pub fn hasAutoUpdateResources(self: *ResourceManager) bool {
        self.mutex.lockUncancelable(self.io);
        defer self.mutex.unlock(self.io);

        var iter = self.resources.iterator();
        while (iter.next()) |entry| {
            const res = entry.value_ptr.*;
            if (res.auto_update_interval_seconds) |interval_sec| {
                if (interval_sec > 0) return true;
            }
        }
        return false;
    }

    /// 启动自动更新线程（用于 remote 和 local auto_reload）
    pub fn startAutoUpdate(self: *ResourceManager) !std.Thread {
        const context: auto_update.Context = .{
            .io = self.io,
            .allocator = self.allocator,
            .resources = &self.resources,
            .resources_mutex = &self.mutex,
            .stop_requested = &self.stop_requested,
            .callback_ctx = self,
            .waitForWakeOrTimeout = managerWaitForWakeOrTimeout,
            .loadResource = managerLoadResource,
        };
        return try runtime_threading.spawn(auto_update.worker, .{context});
    }

    /// 请求自动更新线程退出。
    pub fn requestStop(self: *ResourceManager) void {
        self.stop_requested.store(true, .release);
        self.wakeup.trigger();
    }

    fn waitForWakeOrTimeout(self: *ResourceManager, timeout_ms: i32) bool {
        var fds = [_]compat_poll.pollfd{
            .{ .fd = self.wakeup.recv_sock, .events = @intCast(compat_poll.POLL.IN), .revents = 0 },
            .{ .fd = compat_signal.stopWakeupFd() orelse self.wakeup.recv_sock, .events = @intCast(compat_poll.POLL.IN), .revents = 0 },
        };

        const ready = compat_poll.poll(&fds, timeout_ms) catch |err| {
            if (err == error.Interrupted) return self.isShuttingDown();
            logger.err(SCOPE, "自动更新等待失败，线程退出: error={s}", .{@errorName(err)});
            compat_signal.requestFailure();
            return true;
        };
        if (ready == 0) return self.isShuttingDown();

        if (compat_poll.hasError(fds[0].revents) or compat_poll.hasError(fds[1].revents)) {
            logger.err(SCOPE, "自动更新 poll fd 失效，线程退出: queue_revents={d} stop_revents={d}", .{ fds[0].revents, fds[1].revents });
            compat_signal.requestFailure();
            return true;
        }

        const stop_fd = compat_signal.stopWakeupFd();
        const input_mask: compat_poll.Revents = @intCast(compat_poll.POLL.IN);
        if (stop_fd != null and (fds[1].revents & input_mask) != 0) {
            return true;
        }

        if ((fds[0].revents & input_mask) != 0) {
            self.wakeup.drain() catch |err| {
                logger.err(SCOPE, "自动更新 wakeup 消费失败: error={s}", .{@errorName(err)});
                compat_signal.requestFailure();
                return true;
            };
        }

        return self.isShuttingDown();
    }
};
