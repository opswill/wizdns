// upstream/resolver/runtime_lifecycle.zig - startup runtime allocation and shutdown.

const std = @import("std");
const platform = @import("../../platform/mod.zig");
const async_driver = @import("../../outbound/dns_client/async_driver.zig");
const driver_pool = @import("driver_pool.zig");
const runtime_event_loop_lifecycle = @import("runtime_event_loop_lifecycle.zig");
const negotiation = @import("../../outbound/dns_client/doh/auto/requests.zig");
const request_tracker = @import("../../outbound/dns_client/async_request_tracker.zig");
const runtime_lane = @import("runtime_lane.zig");

const compat_time = platform.compat.time;

fn ensureRunning(comptime Resolver: type, resolver: *Resolver) !void {
    if (resolver.runtime_shutdown.load(.acquire)) return error.Stopping;
    if (resolver.process_stop) |source| if (source.isStopped()) return error.Interrupted;
}

pub fn ensureRuntime(comptime Resolver: type, resolver: *Resolver) !void {
    try ensureRunning(Resolver, resolver);
    if (resolver.runtime_ready.load(.acquire)) return;

    resolver.runtime_lanes_init_mutex.lockUncancelable(std.Options.debug_io);
    defer resolver.runtime_lanes_init_mutex.unlock(std.Options.debug_io);

    try ensureRunning(Resolver, resolver);

    if (resolver.async_drivers) |drivers| {
        if (resolver.runtime_lanes.len == 0) {
            try allocLanes(Resolver, resolver, drivers);
        }
        for (resolver.runtime_lanes) |*lane| {
            lane.metrics_context = resolver;
            lane.publish_metrics = Resolver.publishCompletionMetrics;
        }
        try runtime_event_loop_lifecycle.ensure(Resolver, resolver);
        resolver.runtime_ready.store(true, .release);
        return;
    }
    if (!resolver.protocol_config_owned) return error.ProtocolHandlerNotInitialized;

    const driver_count = resolver.configured_driver_count;
    if (driver_count == 0) return error.ProtocolHandlerNotInitialized;
    var runtime_published = false;
    errdefer {
        if (!runtime_published) {
            _ = resolver.runtime_create_fail_total.fetchAdd(1, .monotonic);
        }
    }

    var config = resolver.protocol_config;
    errdefer destroyRequestStorage(Resolver, resolver);
    switch (config.protocol) {
        .doh, .doh1, .doh2, .doh3, .doq => {
            const storage = blk: {
                const storage = try resolver.allocator.create(request_tracker.Records(request_tracker.Record).Storage);
                errdefer resolver.allocator.destroy(storage);
                storage.* = try request_tracker.Records(request_tracker.Record).Storage.init(resolver.allocator, 2 * resolver.query_limit);
                break :blk storage;
            };
            resolver.runtime_requests = storage;
            config.request_storage = storage;
        },
        else => {},
    }
    switch (config.protocol) {
        .tcp, .dot, .doh, .doh1, .doh2, .doh3, .doq => {
            const objects = try @import("../../outbound/dns_client/request_objects.zig").Storage.create(resolver.allocator, 2 * resolver.query_limit);
            resolver.runtime_objects = objects;
            config.request_objects = objects;
        },
        else => {},
    }
    if (config.protocol == .udp) {
        const storage = try @import("../../outbound/dns_client/udp/state.zig").Storage.create(resolver.allocator, 2 * resolver.query_limit);
        resolver.runtime_udp = storage;
        config.udp_storage = storage;
    }
    if (config.protocol == .doh) {
        const storage = try resolver.allocator.create(negotiation.Requests.Storage);
        errdefer resolver.allocator.destroy(storage);
        storage.* = try negotiation.Requests.Storage.init(resolver.allocator, 2 * resolver.query_limit);
        resolver.runtime_negotiations = storage;
        config.negotiation_storage = storage;
    }
    var drivers_opt: ?[]async_driver.AsyncDriver = try driver_pool.create(resolver.io, resolver.allocator, config, driver_count, resolver.fallback_h1_drivers);
    errdefer driver_pool.destroy(resolver.allocator, &drivers_opt);

    try allocLanes(Resolver, resolver, drivers_opt.?);
    const lanes = resolver.runtime_lanes;
    errdefer if (!runtime_published) {
        for (lanes) |*lane| lane.deinit();
        resolver.allocator.free(lanes);
        destroyStorage(Resolver, resolver);
    };

    resolver.async_drivers = drivers_opt;
    resolver.owns_async_drivers = true;
    resolver.runtime_lanes = lanes;
    errdefer if (!runtime_published) {
        resolver.async_drivers = null;
        resolver.owns_async_drivers = false;
        resolver.runtime_lanes = &.{};
    };

    for (lanes) |*lane| {
        lane.metrics_context = resolver;
        lane.publish_metrics = Resolver.publishCompletionMetrics;
    }
    try runtime_event_loop_lifecycle.ensure(Resolver, resolver);

    drivers_opt = null;
    resolver.runtime_last_used_ns.store(compat_time.monotonicNs(), .release);
    _ = resolver.runtime_generation.fetchAdd(1, .monotonic);
    _ = resolver.runtime_warm_total.fetchAdd(1, .monotonic);
    runtime_published = true;
    resolver.runtime_ready.store(true, .release);
}

fn allocLanes(comptime Resolver: type, resolver: *Resolver, drivers: []async_driver.AsyncDriver) !void {
    const storage = try resolver.allocator.create(runtime_lane.Storage);
    errdefer resolver.allocator.destroy(storage);
    storage.* = try runtime_lane.Storage.init(resolver.allocator, resolver.query_limit);
    errdefer storage.deinit();
    const lanes = try runtime_lane.alloc(resolver.allocator, drivers, storage);
    resolver.runtime_storage = storage;
    resolver.runtime_lanes = lanes;
}

fn destroyStorage(comptime Resolver: type, resolver: *Resolver) void {
    if (resolver.runtime_storage) |storage| {
        storage.deinit();
        resolver.allocator.destroy(storage);
        resolver.runtime_storage = null;
    }
}

fn destroyRequestStorage(comptime Resolver: type, resolver: *Resolver) void {
    if (resolver.runtime_udp) |storage| {
        storage.destroy();
        resolver.runtime_udp = null;
    }
    if (resolver.runtime_objects) |storage| {
        storage.destroy();
        resolver.runtime_objects = null;
    }
    if (resolver.runtime_negotiations) |storage| {
        storage.deinit();
        resolver.allocator.destroy(storage);
        resolver.runtime_negotiations = null;
    }
    if (resolver.runtime_requests) |storage| {
        storage.deinit();
        resolver.allocator.destroy(storage);
        resolver.runtime_requests = null;
    }
}

pub fn beginUse(comptime Resolver: type, resolver: *Resolver) !void {
    try ensureRunning(Resolver, resolver);
    if (!try resolver.runtime_gate.acquire()) return error.Stopping;
}

pub fn endUse(comptime Resolver: type, resolver: *Resolver) void {
    resolver.runtime_gate.release();
}

pub fn release(comptime Resolver: type, resolver: *Resolver) void {
    resolver.runtime_lanes_init_mutex.lockUncancelable(std.Options.debug_io);
    resolver.runtime_shutdown.store(true, .release);
    _ = resolver.runtime_gate.close();
    resolver.runtime_lanes_init_mutex.unlock(std.Options.debug_io);

    // Owner terminal delivery releases completion users. Publishers already
    // admitted must be able to leave initialization locks while we wait.
    runtime_event_loop_lifecycle.stop(Resolver, resolver);
    resolver.runtime_gate.waitDrained();
    resolver.runtime_lanes_init_mutex.lockUncancelable(std.Options.debug_io);
    defer resolver.runtime_lanes_init_mutex.unlock(std.Options.debug_io);
    destroyStoppedRuntime(Resolver, resolver);
}

// Lifecycle mutex held; owners joined and all runtime uses released.
fn destroyStoppedRuntime(comptime Resolver: type, resolver: *Resolver) void {
    const had_runtime = resolver.async_drivers != null or resolver.runtime_lanes.len != 0 or resolver.runtime_event_loop_threads.len != 0;
    resolver.runtime_ready.store(false, .release);
    if (resolver.runtime_lanes.len != 0) {
        for (resolver.runtime_lanes) |*lane| {
            lane.deinit();
            if (resolver.owns_async_drivers and !lane.driver_retired) lane.driver.deinit();
        }
        if (resolver.owns_async_drivers) {
            resolver.allocator.free(resolver.async_drivers.?);
            resolver.async_drivers = null;
        }
        resolver.allocator.free(resolver.runtime_lanes);
        resolver.runtime_lanes = &.{};
    }
    destroyStorage(Resolver, resolver);
    for (resolver.runtime_controls) |*control| control.deinit();
    resolver.allocator.free(resolver.runtime_controls);
    resolver.runtime_controls = &.{};
    if (resolver.runtime_owner_storage) |owner_storage| {
        owner_storage.deinit();
        resolver.allocator.destroy(owner_storage);
        resolver.runtime_owner_storage = null;
    }
    if (resolver.owns_async_drivers) {
        driver_pool.destroy(resolver.allocator, &resolver.async_drivers);
    } else {
        resolver.async_drivers = null;
    }
    resolver.owns_async_drivers = false;
    destroyRequestStorage(Resolver, resolver);
    resolver.runtime_last_used_ns.store(0, .release);
    if (had_runtime) {
        _ = resolver.runtime_generation.fetchAdd(1, .monotonic);
    }
}
