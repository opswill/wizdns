// src/app/resource_runtime.zig - resource manager lifecycle wiring

const std = @import("std");
const cache = @import("../cache/mod.zig");
const config = @import("../config/mod.zig");
const metrics = @import("../observability/metrics.zig");
const logger = @import("../observability/logger.zig");
const platform = @import("../platform/mod.zig");
const resources = @import("../resources/mod.zig");
const socks5 = @import("../transport/socks5/mod.zig");
const metrics_sources = @import("metrics_sources.zig");

const SCOPE = "app.resource_runtime";

pub const ResourceRuntime = struct {
    allocator: std.mem.Allocator,
    manager: ?*resources.ResourceManager = null,
    update_thread: ?std.Thread = null,
    metrics_collector: ?*metrics.MetricsCollector = null,

    pub fn init(
        io: std.Io,
        allocator: std.mem.Allocator,
        resource_configs: []const config.types.ResourceConfig,
        bootstrap_proxy_resolver: ?socks5.ProxyAddressResolver,
        metrics_collector: ?*metrics.MetricsCollector,
    ) !ResourceRuntime {
        var runtime: ResourceRuntime = .{ .allocator = allocator, .metrics_collector = metrics_collector };
        errdefer runtime.deinit();

        if (resource_configs.len == 0) return runtime;

        logger.info(SCOPE, "Initializing resource manager: resources={d}", .{resource_configs.len});

        const mgr = try allocator.create(resources.ResourceManager);
        mgr.* = resources.ResourceManager.init(io, allocator, bootstrap_proxy_resolver) catch |err| {
            allocator.destroy(mgr);
            return err;
        };
        mgr.setPolicyEpochBumper(cache.policy_epoch.bump);
        runtime.manager = mgr;

        for (resource_configs) |res_cfg| {
            if (platform.compat.signal.shouldStop()) return error.Interrupted;
            try mgr.addResource(resources.types.ResourceConfig.fromConfig(res_cfg));
        }

        mgr.freeze();
        const auto_update_enabled = mgr.hasAutoUpdateResources();
        if (auto_update_enabled) {
            runtime.update_thread = try mgr.startAutoUpdate();
        }
        if (metrics_collector) |collector| {
            collector.attachResourceSource(mgr, metrics_sources.snapshotResourceMetrics);
        }
        logger.info(SCOPE, "Resource manager started: auto_update={}", .{auto_update_enabled});
        return runtime;
    }

    pub fn deinit(self: *ResourceRuntime) void {
        if (self.metrics_collector) |collector| {
            collector.detachResourceSource();
            self.metrics_collector = null;
        }
        const mgr = self.manager orelse return;
        mgr.requestStop();
        if (self.update_thread) |thread| {
            thread.join();
            self.update_thread = null;
        }
        mgr.deinit();
        self.allocator.destroy(mgr);
        self.manager = null;
    }
};
