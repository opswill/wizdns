// Test-owned resolver shard controls bind lanes for direct runtime fixtures.
const std = @import("std");
const resolver = @import("wizdns").internals.upstream.resolver;
const Lane = resolver.runtime_lane.RuntimeLane;
const OwnerStorage = resolver.socket_owner.Owner.Storage;
const Control = resolver.runtime_control.Control;

pub const RuntimeControls = struct {
    allocator: std.mem.Allocator,
    lanes: []Lane,
    controls: []Control,
    owner_storage: *OwnerStorage,

    pub fn init(allocator: std.mem.Allocator, lanes: []Lane, shard_count: usize) !RuntimeControls {
        std.debug.assert(shard_count > 0 and shard_count <= lanes.len);
        const sockets = try resolver.socket_owner.Owner.socketCapacity(lanes.len);
        const capacity = try std.math.add(usize, lanes.len, sockets);
        const owner_storage = try allocator.create(OwnerStorage);
        errdefer allocator.destroy(owner_storage);
        owner_storage.* = try OwnerStorage.init(allocator, std.math.cast(u32, capacity) orelse return error.CapacityExceeded, std.math.cast(u32, capacity - lanes.len) orelse return error.CapacityExceeded);
        errdefer owner_storage.deinit();
        const controls = try allocator.alloc(Control, shard_count);
        errdefer allocator.free(controls);
        var initialized: usize = 0;
        errdefer for (controls[0..initialized]) |*control| control.deinit();
        for (controls, 0..) |*control, shard_index| {
            control.* = try Control.initShared(allocator, (lanes.len - 1 - shard_index) / shard_count + 1, owner_storage);
            initialized += 1;
        }
        for (lanes, 0..) |*lane, index| {
            std.debug.assert(lane.control == null);
            lane.control = &controls[index % shard_count];
            lane.control_index = index / shard_count;
        }
        return .{ .allocator = allocator, .lanes = lanes, .controls = controls, .owner_storage = owner_storage };
    }

    pub fn isDrained(lane: *Lane) bool {
        lane.controls.mutex.lockUncancelable(std.Options.debug_io);
        defer lane.controls.mutex.unlock(std.Options.debug_io);
        return lane.inflight() == 0 and lane.entry_count == 0 and
            lane.controls.live == 0 and lane.controls.publishers.users() == 0;
    }

    pub fn deinit(self: *RuntimeControls) void {
        for (self.lanes) |*lane| lane.control = null;
        for (self.controls) |*control| control.deinit();
        self.allocator.free(self.controls);
        self.owner_storage.deinit();
        self.allocator.destroy(self.owner_storage);
    }
};
