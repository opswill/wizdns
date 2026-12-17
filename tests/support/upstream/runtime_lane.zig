// Standalone test lanes own a server storage fixture through publisher drain.
const std = @import("std");
const runtime = @import("wizdns").internals.upstream.resolver.runtime_lane;
const Driver = @import("wizdns").internals.outbound.dns_client.async_driver.AsyncDriver;

pub fn init(lane: *runtime.RuntimeLane, allocator: std.mem.Allocator, driver: Driver, capacity: usize) !void {
    const storage = try allocator.create(runtime.Storage);
    errdefer allocator.destroy(storage);
    storage.* = try runtime.Storage.init(allocator, capacity);
    errdefer storage.deinit();
    try lane.init(allocator, driver, storage);
}

pub fn deinit(lane: *runtime.RuntimeLane) void {
    const storage = lane.storage;
    const allocator = storage.allocator;
    lane.deinit();
    storage.deinit();
    allocator.destroy(storage);
}
