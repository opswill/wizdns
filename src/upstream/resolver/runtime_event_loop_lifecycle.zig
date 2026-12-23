// upstream/resolver/runtime_event_loop_lifecycle.zig - lifecycle glue for resolver runtime owner threads.

const std = @import("std");
const runtime_threading = @import("../../runtime/threading.zig");
const runtime_event_loop = @import("runtime_event_loop.zig");
const OwnerStorage = @import("socket_owner.zig").Owner.Storage;
const Control = @import("runtime_control.zig").Control;

pub fn ensure(comptime Resolver: type, resolver: *Resolver) !void {
    resolver.runtime_event_loop_mutex.lockUncancelable(std.Options.debug_io);
    defer resolver.runtime_event_loop_mutex.unlock(std.Options.debug_io);

    if (resolver.process_stop) |source| {
        if (source.isStopped()) return error.Interrupted;
    }
    if (resolver.runtime_shutdown.load(.acquire)) return error.Stopping;
    if (resolver.runtime_event_loop_threads.len != 0) return;

    const event_loop_count = resolver.workers;
    if (event_loop_count == 0 or event_loop_count > resolver.runtime_lanes.len) return error.ProtocolHandlerNotInitialized;
    const threads = try resolver.allocator.alloc(std.Thread, event_loop_count);
    errdefer resolver.allocator.free(threads);

    const socket_capacity = try @import("socket_owner.zig").Owner.socketCapacity(resolver.runtime_lanes.len);
    const object_capacity = try std.math.add(usize, resolver.runtime_lanes.len, socket_capacity);
    const owner_storage = try resolver.allocator.create(OwnerStorage);
    errdefer resolver.allocator.destroy(owner_storage);
    owner_storage.* = try OwnerStorage.init(resolver.allocator, std.math.cast(u32, object_capacity) orelse return error.CapacityExceeded, std.math.cast(u32, socket_capacity) orelse return error.CapacityExceeded);
    errdefer owner_storage.deinit();

    const controls = try resolver.allocator.alloc(Control, event_loop_count);
    var initialized: usize = 0;
    errdefer {
        for (resolver.runtime_lanes) |*lane| lane.control = null;
        for (controls[0..initialized]) |*control| control.deinit();
        resolver.allocator.free(controls);
    }
    for (controls, 0..) |*control, index| {
        const lane_count = 1 + (resolver.runtime_lanes.len - 1 - index) / event_loop_count;
        control.* = try Control.initShared(resolver.allocator, lane_count, owner_storage);
        initialized += 1;
    }
    for (resolver.runtime_lanes, 0..) |*lane, index| {
        lane.metrics_context = resolver;
        lane.publish_metrics = Resolver.publishCompletionMetrics;
        lane.control = &controls[index % event_loop_count];
        lane.control_index = index / event_loop_count;
    }

    resolver.runtime_event_loop_stop.store(false, .seq_cst);
    resolver.runtime_start.mutex.lockUncancelable(std.Options.debug_io);
    resolver.runtime_start.committed = false;
    var startup_locked = true;
    defer if (startup_locked) resolver.runtime_start.mutex.unlock(std.Options.debug_io);
    var spawned: usize = 0;
    errdefer {
        resolver.runtime_event_loop_stop.store(true, .seq_cst);
        resolver.runtime_start.mutex.unlock(std.Options.debug_io);
        startup_locked = false;
        for (threads[0..spawned]) |thread| {
            thread.join();
        }
        resolver.runtime_event_loop_stop.store(false, .seq_cst);
    }

    while (spawned < event_loop_count) : (spawned += 1) {
        threads[spawned] = try runtime_threading.spawn(runtime_event_loop.run, .{runtime_event_loop.Shard{
            .allocator = resolver.allocator,
            .lanes = resolver.runtime_lanes,
            .stop = &resolver.runtime_event_loop_stop,
            .process_stop = resolver.process_stop,
            .shard_index = spawned,
            .shard_count = event_loop_count,
            .startup = &resolver.runtime_start,
            .owns_drivers = resolver.owns_async_drivers,
            .wait_metrics = &resolver.runtime_wait,
        }});
    }
    resolver.runtime_owner_storage = owner_storage;
    resolver.runtime_controls = controls;
    resolver.runtime_event_loop_threads = threads;
    resolver.runtime_start.committed = true;
}

pub fn stop(comptime Resolver: type, resolver: *Resolver) void {
    resolver.runtime_event_loop_mutex.lockUncancelable(std.Options.debug_io);
    resolver.runtime_ready.store(false, .release);
    const threads = resolver.runtime_event_loop_threads;
    resolver.runtime_event_loop_threads = &.{};
    if (threads.len != 0) {
        resolver.runtime_event_loop_stop.store(true, .seq_cst);
        for (resolver.runtime_controls) |*control| control.wake();
    }
    resolver.runtime_event_loop_mutex.unlock(std.Options.debug_io);

    for (threads) |thread| {
        thread.join();
    }
    if (threads.len != 0) resolver.allocator.free(threads);
    resolver.runtime_event_loop_stop.store(false, .seq_cst);
}
