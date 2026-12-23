// Resources resource manager basic tests.

const std = @import("std");
const wizdns = @import("wizdns");

const resources = wizdns.resources;
const resource_types = wizdns.resources.types;
const remote_cache = wizdns.internals.resources.source.remote_cache;
const source_limits = wizdns.internals.resources.source.limits;
const auto_update = wizdns.internals.resources.auto_update;
const content_loader = wizdns.internals.resources.content_loader;
const dns_resolve = wizdns.platform.compat.dns_resolve;
const compat_time = wizdns.platform.compat.time;
const compat_poll = wizdns.platform.compat.poll;
const compat_signal = wizdns.platform.compat.signal;
const compat_socket = wizdns.platform.compat.socket;
const ResponseServer = @import("http_response_server.zig").ResponseServer;
const compat_fs = wizdns.platform.compat.fs;
const cfg = wizdns.config.types;
const tmpdir = @import("../../support/core/tmpdir.zig");

fn waitForReadyRemoteRefresh(resource: *resource_types.Resource, min_ok_total: u64, timeout_ms: u64) !void {
    const deadline = compat_time.monotonicNs() + timeout_ms * std.time.ns_per_ms;

    while (compat_time.monotonicNs() <= deadline) {
        resource.mutex.lockSharedUncancelable(std.testing.io);
        const pending = resource.pending_immediate_remote_refresh;
        const status = resource.status;
        const ok_total = resource.update_ok_total.load(.monotonic);
        resource.mutex.unlockShared(std.testing.io);

        if (!pending and status == .ready and ok_total >= min_ok_total) return;
        compat_time.sleepNs(10 * std.time.ns_per_ms);
    }

    return error.TestExpectedRemoteRefresh;
}

fn stoppedWait(_: *anyopaque, _: i32) bool {
    return true;
}

fn stoppedState(_: *anyopaque) bool {
    return true;
}

const AutoUpdateProbe = struct {
    stop_requested: *std.atomic.Value(bool),
    loads: usize = 0,

    fn wait(ctx: *anyopaque, _: i32) bool {
        const self: *@This() = @ptrCast(@alignCast(ctx));
        self.stop_requested.store(true, .release);
        return false;
    }

    fn load(ctx: *anyopaque, _: *resource_types.Resource, _: bool) anyerror!void {
        const self: *@This() = @ptrCast(@alignCast(ctx));
        self.loads += 1;
    }
};

const RetryScheduleProbe = struct {
    stop_requested: *std.atomic.Value(bool),
    waits: [2]i32 = .{ 0, 0 },
    wait_count: usize = 0,
    loads: usize = 0,

    fn wait(ctx: *anyopaque, timeout_ms: i32) bool {
        const self: *@This() = @ptrCast(@alignCast(ctx));
        if (self.wait_count < self.waits.len) self.waits[self.wait_count] = timeout_ms;
        self.wait_count += 1;
        if (self.wait_count < self.waits.len) return false;
        self.stop_requested.store(true, .release);
        return true;
    }

    fn load(ctx: *anyopaque, _: *resource_types.Resource, _: bool) anyerror!void {
        const self: *@This() = @ptrCast(@alignCast(ctx));
        self.loads += 1;
    }
};

test "resource.manager: broken auto-update wakeup stops the process" {
    try compat_signal.init();
    defer compat_signal.deinit();

    var mgr = try resources.ResourceManager.init(std.testing.io, std.testing.allocator, null);
    defer {
        mgr.wakeup.recv_sock = compat_poll.INVALID_FD;
        mgr.deinit();
    }
    compat_socket.close(mgr.wakeup.recv_sock);
    const update_thread = try mgr.startAutoUpdate();

    const deadline_ns = compat_time.monotonicNs() + std.time.ns_per_s;
    while (!compat_signal.shouldStop() and compat_time.monotonicNs() < deadline_ns) {
        compat_time.sleepNs(std.time.ns_per_ms);
    }
    const observed_stop = compat_signal.shouldStop();
    if (!observed_stop) mgr.requestStop();
    update_thread.join();

    try std.testing.expect(observed_stop);
}

test "resource.manager: duplicate resource name is rejected without replacing existing resource" {
    const allocator = std.testing.allocator;

    var mgr = try resources.ResourceManager.init(std.testing.io, allocator, null);
    defer mgr.deinit();

    try mgr.addResource(.{
        .name = "domains",
        .type = .@"inline",
        .format = .domain_list,
        .source = .{ .@"inline" = .{ .data = &[_][]const u8{"one.example"} } },
    });

    try std.testing.expectError(error.DuplicateResourceName, mgr.addResource(.{
        .name = "domains",
        .type = .@"inline",
        .format = .domain_list,
        .source = .{ .@"inline" = .{ .data = &[_][]const u8{"two.example"} } },
    }));

    try std.testing.expect(try mgr.isDomainInResource("domains", "one.example"));
    try std.testing.expect(!try mgr.isDomainInResource("domains", "two.example"));
}

test "resource.manager: startup resource loading preserves the auto-update delay" {
    var mgr = try resources.ResourceManager.init(std.testing.io, std.testing.allocator, null);
    defer mgr.deinit();

    try mgr.addResource(.{
        .name = "startup-resource",
        .type = .@"inline",
        .format = .domain_list,
        .source = .{ .@"inline" = .{ .data = &[_][]const u8{"example.com"} } },
    });

    var fds = [_]compat_poll.pollfd{.{
        .fd = mgr.wakeup.recv_sock,
        .events = @intCast(compat_poll.POLL.IN),
        .revents = 0,
    }};
    try std.testing.expectEqual(@as(usize, 0), try compat_poll.poll(&fds, 0));
}

test "resource.manager: local source rejects content above the shared limit" {
    const allocator = std.testing.allocator;
    var tmp = tmpdir.Tmp.init();
    defer tmp.deinit();

    {
        var file = try tmp.dir().createFile(std.testing.io, "oversized.list", .{});
        defer file.close(std.testing.io);
        try file.setLength(std.testing.io, source_limits.MAX_CONTENT_BYTES + 1);
    }
    const path = try tmp.pathAlloc(allocator, "oversized.list");
    defer allocator.free(path);

    var mgr = try resources.ResourceManager.init(std.testing.io, allocator, null);
    defer mgr.deinit();
    try std.testing.expectError(error.FileTooBig, mgr.addResource(.{
        .name = "oversized-local",
        .type = .local,
        .format = .domain_list,
        .source = .{ .local = .{ .path = path } },
    }));
}

test "resource.manager: domain and addr lookups use snapshot indexes" {
    const allocator = std.testing.allocator;

    var mgr = try resources.ResourceManager.init(std.testing.io, allocator, null);
    defer mgr.deinit();

    try mgr.addResource(.{
        .name = "domains",
        .type = .@"inline",
        .format = .domain_list,
        .source = .{ .@"inline" = .{ .data = &[_][]const u8{ "Example.COM", "*.cache.test" } } },
    });
    try mgr.addResource(.{
        .name = "addrs",
        .type = .@"inline",
        .format = .addr_list,
        .source = .{ .@"inline" = .{ .data = &[_][]const u8{"10.0.0.0/8"} } },
    });

    const domain_resource = mgr.getResource("domains") orelse return error.TestExpectedResource;
    {
        domain_resource.mutex.lockSharedUncancelable(std.testing.io);
        defer domain_resource.mutex.unlockShared(std.testing.io);
        try std.testing.expect(domain_resource.data.? == .sing_box);
    }

    const addr_resource = mgr.getResource("addrs") orelse return error.TestExpectedResource;
    {
        addr_resource.mutex.lockSharedUncancelable(std.testing.io);
        defer addr_resource.mutex.unlockShared(std.testing.io);
        try std.testing.expect(addr_resource.data.? == .sing_box);
    }

    try std.testing.expect(try mgr.isDomainInResource("domains", "Example.COM"));
    try std.testing.expect(try mgr.isDomainInResource("domains", "example.com"));
    try std.testing.expect(!try mgr.isDomainInResource("domains", "absent.example"));
    try std.testing.expect(try mgr.isDomainInResource("domains", "api.cache.test"));

    const addr = try dns_resolve.parseIpLiteral("10.2.3.4", 0);
    try std.testing.expect(mgr.isAddrInResource("addrs", addr));
    try std.testing.expect(!mgr.isAddrInResource("addrs", try dns_resolve.parseIpLiteral("192.0.2.1", 0)));
}

test "resource.manager: zone memory snapshot includes owned record strings" {
    const allocator = std.testing.allocator;
    var mgr = try resources.ResourceManager.init(std.testing.io, allocator, null);
    defer mgr.deinit();

    try mgr.addResource(.{
        .name = "zone-memory",
        .type = .@"inline",
        .format = .zone_file,
        .source = .{ .@"inline" = .{ .data = &.{
            "$ORIGIN example.com.",
            "alias IN CNAME target.example.com.",
        } } },
    });

    const snapshots = try mgr.snapshotMetrics(allocator);
    defer allocator.free(snapshots);
    try std.testing.expectEqual(@as(usize, 1), snapshots.len);
    try std.testing.expect(snapshots[0].snapshot_string_bytes >=
        "example.com.".len + "alias.example.com.".len + "target.example.com.".len);
    try std.testing.expectEqual(snapshots[0].snapshot_bytes, snapshots[0].snapshot_container_bytes +
        snapshots[0].snapshot_matcher_core_bytes +
        snapshots[0].snapshot_matcher_index_bytes +
        snapshots[0].snapshot_string_bytes +
        snapshots[0].snapshot_regex_bytes +
        snapshots[0].snapshot_addr_bytes +
        snapshots[0].snapshot_rule_bytes +
        snapshots[0].snapshot_lookup_index_bytes);
}

test "resource.manager: remote cache fallback marks pending immediate refresh" {
    const allocator = std.testing.allocator;
    var tmp = tmpdir.Tmp.init();
    defer tmp.deinit();

    const cache_dir = try tmp.rootPathAlloc(allocator);
    defer allocator.free(cache_dir);

    const resource_name = "cachedremote";
    const url = "http://example.com/domains.txt";
    try remote_cache.save(std.testing.io, allocator, cache_dir, resource_name, url, "cached.example\n", null, null);

    var mgr = try resources.ResourceManager.init(std.testing.io, allocator, null);
    defer mgr.deinit();

    try mgr.addResource(.{
        .name = resource_name,
        .type = .remote,
        .format = .domain_list,
        .source = .{ .remote = .{
            .url = url,
            .cache_path = cache_dir,
            .update_interval = "1d",
        } },
    });

    try std.testing.expect(try mgr.isDomainInResource(resource_name, "cached.example"));

    const snapshots = try mgr.snapshotMetrics(allocator);
    defer allocator.free(snapshots);
    try std.testing.expectEqual(@as(usize, 1), snapshots.len);
    try std.testing.expectEqualStrings("ready", snapshots[0].status);
    try std.testing.expect(snapshots[0].snapshot_bytes > 0);
    try std.testing.expect(snapshots[0].build_peak_bytes >= snapshots[0].snapshot_bytes);
    try std.testing.expect(snapshots[0].reload_overlap_bytes >= snapshots[0].snapshot_bytes);
    try std.testing.expect(snapshots[0].pending_remote_refresh);
}

test "resource.remote_cache: saving content without validators clears stale metadata" {
    const allocator = std.testing.allocator;
    var tmp = tmpdir.Tmp.init();
    defer tmp.deinit();

    const cache_dir = try tmp.rootPathAlloc(allocator);
    defer allocator.free(cache_dir);
    const resource_name = "cache-meta";
    const url = "https://example.com/domains.txt";

    try remote_cache.save(std.testing.io, allocator, cache_dir, resource_name, url, "old.example\n", "etag-old", null);
    try remote_cache.save(std.testing.io, allocator, cache_dir, resource_name, url, "new.example\n", null, null);

    const content = try remote_cache.loadFromCache(std.testing.io, allocator, cache_dir, resource_name, url);
    defer allocator.free(content);
    try std.testing.expectEqualStrings("new.example\n", content);

    const meta = try remote_cache.loadCacheMeta(std.testing.io, allocator, cache_dir, resource_name, url);
    defer meta.deinit(allocator);
    try std.testing.expect(meta.etag == null);
    try std.testing.expect(meta.last_modified == null);
}

test "resource.remote_cache: cache paths are not limited to 256 bytes" {
    const allocator = std.testing.allocator;
    var tmp = tmpdir.Tmp.init();
    defer tmp.deinit();

    const long_component = try allocator.alloc(u8, 200);
    defer allocator.free(long_component);
    @memset(long_component, 'a');
    const cache_dir = try tmp.pathAlloc(allocator, long_component);
    defer allocator.free(cache_dir);
    try compat_fs.createDirPath(std.testing.io, cache_dir);

    const resource_name = "resource-name-that-makes-the-complete-cache-path-longer-than-the-old-buffer";
    const url = "https://example.com/long-cache-path.txt";
    try remote_cache.save(std.testing.io, allocator, cache_dir, resource_name, url, "long.example\n", "etag-long", null);

    const content = try remote_cache.loadFromCache(std.testing.io, allocator, cache_dir, resource_name, url);
    defer allocator.free(content);
    try std.testing.expectEqualStrings("long.example\n", content);

    const meta = try remote_cache.loadCacheMeta(std.testing.io, allocator, cache_dir, resource_name, url);
    defer meta.deinit(allocator);
    try std.testing.expectEqualStrings("etag-long", meta.etag.?);
}

test "resource.manager: empty remote cache remains a valid offline snapshot" {
    const allocator = std.testing.allocator;
    var tmp = tmpdir.Tmp.init();
    defer tmp.deinit();

    const cache_dir = try tmp.rootPathAlloc(allocator);
    defer allocator.free(cache_dir);
    const resource_name = "empty-cache";
    const url = "ftp://offline.example/empty.txt";
    try remote_cache.save(std.testing.io, allocator, cache_dir, resource_name, url, "", null, null);

    var mgr = try resources.ResourceManager.init(std.testing.io, allocator, null);
    defer mgr.deinit();
    try mgr.addResource(.{
        .name = resource_name,
        .type = .remote,
        .format = .domain_list,
        .source = .{ .remote = .{
            .url = url,
            .cache_path = cache_dir,
            .update_interval = "1d",
        } },
    });

    const snapshots = try mgr.snapshotMetrics(allocator);
    defer allocator.free(snapshots);
    try std.testing.expectEqual(@as(usize, 1), snapshots.len);
    try std.testing.expectEqualStrings("ready", snapshots[0].status);
    try std.testing.expectEqual(@as(usize, 0), snapshots[0].entries);
}

test "resource.remote_cache: duplicate metadata replaces owned values without leaks" {
    const allocator = std.testing.allocator;
    var tmp = tmpdir.Tmp.init();
    defer tmp.deinit();

    const cache_dir = try tmp.rootPathAlloc(allocator);
    defer allocator.free(cache_dir);
    const resource_name = "duplicate-meta";
    const url = "https://example.com/duplicate.txt";
    try remote_cache.save(std.testing.io, allocator, cache_dir, resource_name, url, "cached", null, null);
    const meta_files = try compat_fs.listFilePathsMatchingAlloc(std.testing.io, allocator, cache_dir, "", ".meta");
    defer {
        for (meta_files) |path| allocator.free(path);
        allocator.free(meta_files);
    }
    try std.testing.expectEqual(@as(usize, 1), meta_files.len);

    {
        var file = try compat_fs.createFile(std.testing.io, meta_files[0], .{});
        defer file.close(std.testing.io);
        try file.writeStreamingAll(std.testing.io, "etag: old\n" ++
            "etag: new\n" ++
            "last_modified: old-date\n" ++
            "last_modified: new-date\n");
    }

    const meta = try remote_cache.loadCacheMeta(std.testing.io, allocator, cache_dir, resource_name, url);
    defer meta.deinit(allocator);
    try std.testing.expectEqualStrings("new", meta.etag.?);
    try std.testing.expectEqualStrings("new-date", meta.last_modified.?);
}

test "resource.content_loader: shutdown does not fall back to cache" {
    const allocator = std.testing.allocator;
    var tmp = tmpdir.Tmp.init();
    defer tmp.deinit();
    const cache_dir = try tmp.rootPathAlloc(allocator);
    defer allocator.free(cache_dir);

    const name = "shutdown-cache";
    const url = "https://example.com/shutdown.txt";
    try remote_cache.save(std.testing.io, allocator, cache_dir, name, url, "cached.example\n", null, null);

    var stop_requested = std.atomic.Value(bool).init(true);
    const ctx: content_loader.LoadContentContext = .{
        .io = std.testing.io,
        .allocator = allocator,
        .stop_requested = &stop_requested,
        .bootstrap_proxy_resolver = null,
        .callback_ctx = &stop_requested,
        .waitForWakeOrTimeout = stoppedWait,
        .isShuttingDown = stoppedState,
    };
    const config: resource_types.ResourceConfig = .{
        .name = name,
        .type = .remote,
        .format = .domain_list,
        .source = .{ .remote = .{ .url = url, .cache_path = cache_dir } },
    };
    const resource = try resource_types.Resource.init(allocator, config);
    defer resource.deinit();

    try std.testing.expectError(error.Interrupted, content_loader.loadContent(ctx, resource, true, false));
}

test "resource.manager: requestStop wakes auto update worker promptly" {
    const allocator = std.testing.allocator;
    var tmp = tmpdir.Tmp.init();
    defer tmp.deinit();

    const cache_dir = try tmp.rootPathAlloc(allocator);
    defer allocator.free(cache_dir);

    const resource_name = "cachedremote-stop";
    var server = try ResponseServer.init(allocator, &.{"HTTP/1.1 200 OK\r\nContent-Length: 13\r\nConnection: close\r\n\r\nstop.example\n"}, &.{0}, null);
    defer server.deinit() catch |err| std.debug.panic("resource HTTP fixture failed: {t}", .{err});
    const url = try allocator.print("http://127.0.0.1:{d}/stop.txt", .{server.port});
    defer allocator.free(url);
    try remote_cache.save(std.testing.io, allocator, cache_dir, resource_name, url, "stop.example\n", null, null);

    var mgr = try resources.ResourceManager.init(std.testing.io, allocator, null);
    defer mgr.deinit();

    try mgr.addResource(.{
        .name = resource_name,
        .type = .remote,
        .format = .domain_list,
        .source = .{ .remote = .{
            .url = url,
            .cache_path = cache_dir,
            .update_interval = "1d",
        } },
    });

    const worker = try mgr.startAutoUpdate();
    mgr.requestStop();
    worker.join();
}

test "resource: derives update and timeout limits once during initialization" {
    const allocator = std.testing.allocator;
    const resource = try resource_types.Resource.init(allocator, .{
        .name = "derived-limits",
        .type = .remote,
        .format = .domain_list,
        .source = .{ .remote = .{
            .url = "https://example.com/list.txt",
            .update_interval = "1h",
            .timeout = "2m",
        } },
    });
    defer resource.deinit();

    try std.testing.expectEqual(@as(?i64, 3600), resource.auto_update_interval_seconds);
    try std.testing.expectEqual(@as(?u64, 120_000), resource.remote_timeout_ms);
}

test "resource.auto_update: local watch interval prevents an early reload" {
    const allocator = std.testing.allocator;
    var resource = try resource_types.Resource.init(allocator, .{
        .name = "local-watch",
        .type = .local,
        .format = .domain_list,
        .source = .{ .local = .{
            .path = "build.zig",
            .auto_reload = true,
            .watch_interval = "1h",
        } },
    });
    defer resource.deinit();
    resource.last_check = auto_update.monotonicSeconds();
    resource.last_source_identity = .{ .mtime_ns = 0, .size = 0, .inode = 0 };

    var map = std.StringHashMap(*resource_types.Resource).init(allocator);
    defer map.deinit();
    try map.put(resource.config.name, resource);
    var mutex: std.Io.Mutex = .init;
    var stop_requested = std.atomic.Value(bool).init(false);
    var probe = AutoUpdateProbe{ .stop_requested = &stop_requested };

    auto_update.worker(.{
        .io = std.testing.io,
        .allocator = allocator,
        .resources = &map,
        .resources_mutex = &mutex,
        .stop_requested = &stop_requested,
        .callback_ctx = &probe,
        .waitForWakeOrTimeout = AutoUpdateProbe.wait,
        .loadResource = AutoUpdateProbe.load,
    });

    try std.testing.expectEqual(@as(usize, 0), probe.loads);
}

test "resource.auto_update: failed remote refresh observes retry interval" {
    const allocator = std.testing.allocator;
    const resource = try resource_types.Resource.init(allocator, .{
        .name = "failed-remote-refresh",
        .type = .remote,
        .format = .domain_list,
        .source = .{ .remote = .{
            .url = "https://example.com/list.txt",
            .update_interval = "1h",
        } },
    });
    defer resource.deinit();

    const now_epoch = compat_time.epochSeconds();
    resource.last_update = now_epoch - 3600;
    resource.last_check = auto_update.monotonicSeconds();
    resource.last_load_failed = true;
    try std.testing.expect(resource.last_error == null);

    var map = std.StringHashMap(*resource_types.Resource).init(allocator);
    defer map.deinit();
    try map.put(resource.config.name, resource);
    var mutex: std.Io.Mutex = .init;
    var stop_requested = std.atomic.Value(bool).init(false);
    var probe = RetryScheduleProbe{ .stop_requested = &stop_requested };

    auto_update.worker(.{
        .io = std.testing.io,
        .allocator = allocator,
        .resources = &map,
        .resources_mutex = &mutex,
        .stop_requested = &stop_requested,
        .callback_ctx = &probe,
        .waitForWakeOrTimeout = RetryScheduleProbe.wait,
        .loadResource = RetryScheduleProbe.load,
    });

    try std.testing.expectEqual(@as(usize, 0), probe.loads);
    try std.testing.expect(probe.waits[0] >= 59_000 and probe.waits[0] <= 60_000);
    try std.testing.expect(probe.waits[1] >= 59_000 and probe.waits[1] <= 60_000);
}

test "resource.auto_update: long intervals fit the poll timeout" {
    const allocator = std.testing.allocator;
    const resource = try resource_types.Resource.init(allocator, .{
        .name = "long-interval",
        .type = .remote,
        .format = .domain_list,
        .source = .{ .remote = .{
            .url = "https://example.com/list.txt",
            .update_interval = "9223372036854775807s",
        } },
    });
    defer resource.deinit();
    resource.last_check = auto_update.monotonicSeconds();

    var map = std.StringHashMap(*resource_types.Resource).init(allocator);
    defer map.deinit();
    try map.put(resource.config.name, resource);
    var mutex: std.Io.Mutex = .init;
    var stop_requested = std.atomic.Value(bool).init(false);
    var probe = RetryScheduleProbe{ .stop_requested = &stop_requested };

    auto_update.worker(.{
        .io = std.testing.io,
        .allocator = allocator,
        .resources = &map,
        .resources_mutex = &mutex,
        .stop_requested = &stop_requested,
        .callback_ctx = &probe,
        .waitForWakeOrTimeout = RetryScheduleProbe.wait,
        .loadResource = RetryScheduleProbe.load,
    });

    try std.testing.expectEqual(@as(usize, 0), probe.loads);
    const max_poll_ms = std.math.maxInt(i32) / @as(i32, std.time.ms_per_s) * std.time.ms_per_s;
    try std.testing.expectEqual(max_poll_ms, probe.waits[0]);
    try std.testing.expectEqual(max_poll_ms, probe.waits[1]);
}

test "resource.manager: pending immediate refresh clears after successful forced remote update" {
    try checkRemoteRefresh("fresh.example\n", true);
}

test "resource.manager: identical downloads and 304 refresh validators without republishing" {
    try checkRemoteRefresh("cached.example\n", false);
    try checkRemoteRefresh(null, false);
}

fn checkRemoteRefresh(body: ?[]const u8, changed: bool) !void {
    const allocator = std.testing.allocator;
    var tmp = tmpdir.Tmp.init();
    defer tmp.deinit();

    var buf: [256]u8 = undefined;
    const response = if (body) |content|
        try std.fmt.bufPrint(&buf, "HTTP/1.1 200 OK\r\nContent-Length: {d}\r\nETag: new\r\nConnection: close\r\n\r\n{s}", .{ content.len, content })
    else
        "HTTP/1.1 304 Not Modified\r\nETag: new\r\nConnection: close\r\n\r\n";
    var server = try ResponseServer.init(allocator, &.{response}, &.{0}, null);
    defer server.deinit() catch |err| std.debug.panic("resource HTTP fixture failed: {t}", .{err});

    const cache_dir = try tmp.rootPathAlloc(allocator);
    defer allocator.free(cache_dir);

    const resource_name = "pending-refresh";
    const url = try allocator.print("http://127.0.0.1:{d}/domains.txt", .{server.port});
    defer allocator.free(url);

    try remote_cache.save(std.testing.io, allocator, cache_dir, resource_name, url, "cached.example\n", "old", null);
    const old_url = "https://example.com/obsolete-list";
    try remote_cache.save(std.testing.io, allocator, cache_dir, resource_name, old_url, "obsolete.example\n", "old-etag", null);

    var mgr = try resources.ResourceManager.init(std.testing.io, allocator, null);
    defer mgr.deinit();
    mgr.setPolicyEpochBumper(wizdns.cache.policy_epoch.bump);

    try mgr.addResource(.{
        .name = resource_name,
        .type = .remote,
        .format = .domain_list,
        .source = .{ .remote = .{
            .url = url,
            .cache_path = cache_dir,
            .update_interval = "1d",
            .timeout = "1s",
        } },
    });

    const resource = mgr.getResource(resource_name) orelse return error.TestExpectedResource;
    resource.mutex.lockSharedUncancelable(std.testing.io);
    const pending_refresh = resource.pending_immediate_remote_refresh;
    resource.mutex.unlockShared(std.testing.io);
    try std.testing.expect(pending_refresh);
    mgr.freeze();
    const epoch = wizdns.cache.policy_epoch.current();
    const old_cache = try remote_cache.loadFromCache(std.testing.io, allocator, cache_dir, resource_name, old_url);
    allocator.free(old_cache);

    resource.mutex.lockUncancelable(std.testing.io);
    resource.last_check = 0;
    resource.mutex.unlock(std.testing.io);

    {
        const worker = try mgr.startAutoUpdate();
        defer {
            mgr.requestStop();
            worker.join();
        }
        mgr.wakeup.trigger();
        try waitForReadyRemoteRefresh(resource, 2, 2000);
    }
    try std.testing.expectEqual(epoch + @as(u64, @intFromBool(changed)), wizdns.cache.policy_epoch.current());
    try std.testing.expectEqual(changed, try mgr.isDomainInResource(resource_name, "fresh.example"));
    try std.testing.expectEqual(!changed, try mgr.isDomainInResource(resource_name, "cached.example"));
    try std.testing.expectError(error.FileNotFound, remote_cache.loadFromCache(std.testing.io, allocator, cache_dir, resource_name, old_url));
    try std.testing.expectError(error.FileNotFound, remote_cache.loadCacheMeta(std.testing.io, allocator, cache_dir, resource_name, old_url));
    const fresh_cache = try remote_cache.loadFromCache(std.testing.io, allocator, cache_dir, resource_name, url);
    defer allocator.free(fresh_cache);
    try std.testing.expectEqualStrings(if (changed) "fresh.example\n" else "cached.example\n", fresh_cache);
    const meta = try remote_cache.loadCacheMeta(std.testing.io, allocator, cache_dir, resource_name, url);
    defer meta.deinit(allocator);
    try std.testing.expectEqualStrings("new", meta.etag.?);
}

test "resource.manager: failed forced refresh clears immediate pending and keeps old data" {
    const allocator = std.testing.allocator;
    var tmp = tmpdir.Tmp.init();
    defer tmp.deinit();

    const cache_dir = try tmp.rootPathAlloc(allocator);
    defer allocator.free(cache_dir);

    const resource_name = "pending-refresh-fail";
    const url = "ftp://example.com/domains.txt";
    try remote_cache.save(std.testing.io, allocator, cache_dir, resource_name, url, "cached.example\n", null, null);

    var mgr = try resources.ResourceManager.init(std.testing.io, allocator, null);
    defer mgr.deinit();

    try mgr.addResource(.{
        .name = resource_name,
        .type = .remote,
        .format = .domain_list,
        .source = .{ .remote = .{
            .url = url,
            .cache_path = cache_dir,
            .update_interval = "1d",
        } },
    });

    const resource = mgr.getResource(resource_name) orelse return error.TestExpectedResource;
    resource.mutex.lockSharedUncancelable(std.testing.io);
    const pending_refresh = resource.pending_immediate_remote_refresh;
    resource.mutex.unlockShared(std.testing.io);
    try std.testing.expect(pending_refresh);

    resource.mutex.lockUncancelable(std.testing.io);
    resource.last_check = 0;
    resource.mutex.unlock(std.testing.io);

    const worker = try mgr.startAutoUpdate();
    defer {
        mgr.requestStop();
        worker.join();
    }

    mgr.wakeup.trigger();

    const deadline = compat_time.monotonicNs() + 2000 * std.time.ns_per_ms;
    while (resource.update_error_total.load(.monotonic) == 0) {
        if (compat_time.monotonicNs() >= deadline) return error.TestExpectedRemoteRefreshFailure;
        compat_time.sleepNs(std.time.ns_per_ms);
    }
    try std.testing.expect(try mgr.isDomainInResource(resource_name, "cached.example"));
    try std.testing.expectEqual(@as(u64, 1), resource.update_ok_total.load(.monotonic));
    try std.testing.expectEqual(@as(u64, 1), resource.update_error_total.load(.monotonic));
    resource.mutex.lockSharedUncancelable(std.testing.io);
    defer resource.mutex.unlockShared(std.testing.io);
    try std.testing.expect(!resource.pending_immediate_remote_refresh);
    try std.testing.expect(resource.last_load_failed);
}

test "resource.manager: invalid downloaded content preserves the ready snapshot" {
    const allocator = std.testing.allocator;
    var tmp = tmpdir.Tmp.init();
    defer tmp.deinit();
    const body = "{invalid domain list}";
    const response = try allocator.print("HTTP/1.1 200 OK\r\nContent-Length: {d}\r\nConnection: close\r\n\r\n{s}", .{ body.len, body });
    defer allocator.free(response);
    var server = try ResponseServer.init(allocator, &.{response}, &.{0}, null);
    defer server.deinit() catch |err| std.debug.panic("resource HTTP fixture failed: {t}", .{err});
    const cache_dir = try tmp.rootPathAlloc(allocator);
    defer allocator.free(cache_dir);
    const url = try allocator.print("http://127.0.0.1:{d}/domains.txt", .{server.port});
    defer allocator.free(url);
    const name = "invalid-download";
    try remote_cache.save(std.testing.io, allocator, cache_dir, name, url, "cached.example\n", "old-etag", "old-date");

    var mgr = try resources.ResourceManager.init(std.testing.io, allocator, null);
    defer mgr.deinit();
    mgr.setPolicyEpochBumper(wizdns.cache.policy_epoch.bump);
    try mgr.addResource(.{
        .name = name,
        .type = .remote,
        .format = .domain_list,
        .source = .{ .remote = .{
            .url = url,
            .cache_path = cache_dir,
            .update_interval = "1d",
            .timeout = "1s",
        } },
    });
    mgr.freeze();
    const resource = mgr.getResource(name) orelse return error.TestExpectedResource;
    const old_hash = resource.last_content_hash;
    const old_update = resource.last_update;
    const old_epoch = wizdns.cache.policy_epoch.current();
    resource.last_check = 0;

    const worker = try mgr.startAutoUpdate();
    defer {
        mgr.requestStop();
        worker.join();
    }
    mgr.wakeup.trigger();
    const deadline = compat_time.monotonicNs() + 2000 * std.time.ns_per_ms;
    while (resource.update_error_total.load(.monotonic) == 0) {
        if (compat_time.monotonicNs() >= deadline) return error.TestExpectedRemoteRefreshFailure;
        compat_time.sleepNs(std.time.ns_per_ms);
    }

    try std.testing.expect(try mgr.isDomainInResource(name, "cached.example"));
    try std.testing.expect(!try mgr.isDomainInResource(name, "absent.example"));
    try std.testing.expectEqual(old_epoch, wizdns.cache.policy_epoch.current());
    const cached = try remote_cache.loadFromCache(std.testing.io, allocator, cache_dir, name, url);
    defer allocator.free(cached);
    try std.testing.expectEqualStrings("cached.example\n", cached);
    const meta = try remote_cache.loadCacheMeta(std.testing.io, allocator, cache_dir, name, url);
    defer meta.deinit(allocator);
    try std.testing.expectEqualStrings("old-etag", meta.etag.?);
    try std.testing.expectEqualStrings("old-date", meta.last_modified.?);
    var restarted = try resources.ResourceManager.init(std.testing.io, allocator, null);
    defer restarted.deinit();
    try restarted.addResource(resource.config);
    try std.testing.expect(try restarted.isDomainInResource(name, "cached.example"));
    resource.mutex.lockSharedUncancelable(std.testing.io);
    defer resource.mutex.unlockShared(std.testing.io);
    try std.testing.expectEqual(.ready, resource.status);
    try std.testing.expect(resource.last_load_failed);
    try std.testing.expect(resource.last_error != null);
    try std.testing.expectEqual(old_hash, resource.last_content_hash);
    try std.testing.expectEqual(old_update, resource.last_update);
    try std.testing.expectEqual(@as(u64, 1), resource.update_ok_total.load(.monotonic));
}

test "resources.manager: hasAutoUpdateResources only returns true when refresh interval is active" {
    const allocator = std.testing.allocator;
    var tmp = tmpdir.Tmp.init();
    defer tmp.deinit();
    try tmpdir.writeFile(tmp.dir(), "static.txt", "example.com\n");
    const path = try tmp.pathAlloc(allocator, "static.txt");
    defer allocator.free(path);

    var mgr = try resources.ResourceManager.init(std.testing.io, allocator, null);
    defer mgr.deinit();

    try std.testing.expect(!mgr.hasAutoUpdateResources());

    try mgr.addResource(.{
        .name = "static-local",
        .type = .local,
        .format = .domain_list,
        .source = .{ .local = .{ .path = path, .auto_reload = false } },
    });
    try std.testing.expect(!mgr.hasAutoUpdateResources());

    try mgr.addResource(.{
        .name = "reload-local",
        .type = .local,
        .format = .domain_list,
        .source = .{ .local = .{ .path = path, .auto_reload = true } },
    });
    try std.testing.expect(mgr.hasAutoUpdateResources());
}
