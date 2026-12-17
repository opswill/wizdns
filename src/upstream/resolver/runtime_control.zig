// One owner wakeup and a bounded FIFO of lanes with published control work.
const std = @import("std");
const Owner = @import("socket_owner.zig").Owner;
const compat = @import("../../platform/mod.zig").compat;

pub const Control = struct {
    const Storage = std.MultiArrayList(struct { first_queued: bool, second_queued: bool, first: usize, second: usize });

    pub const Batch = struct {
        control: *Control,
        items: []const usize,
        phase: u1,

        /// Publishers use the other phase until this owner releases the batch.
        pub fn deinit(self: Batch) void {
            std.debug.assert(self.control.batch_active);
            const columns = self.control.storage.slice();
            const queued = if (self.phase == 0) columns.items(.first_queued) else columns.items(.second_queued);
            for (self.items) |index| queued[index] = false;
            self.control.batch_active = false;
        }
    };
    allocator: std.mem.Allocator,
    owner: Owner,
    storage: Storage,
    mutex: std.Io.Mutex = .init,
    pending: usize = 0,
    phase: u1 = 0,
    batch_active: bool = false,

    pub fn init(allocator: std.mem.Allocator, capacity: usize, socket_capacity: usize) !Control {
        return initWithOwner(allocator, capacity, try Owner.init(allocator, capacity, socket_capacity, null));
    }

    pub fn initShared(allocator: std.mem.Allocator, capacity: usize, owner_storage: *Owner.Storage) !Control {
        return initWithOwner(allocator, capacity, try Owner.initShared(allocator, owner_storage, capacity, null));
    }

    fn initWithOwner(allocator: std.mem.Allocator, capacity: usize, input: Owner) !Control {
        var owner = input;
        errdefer owner.deinit(allocator);
        var storage = try Storage.initCapacity(allocator, capacity);
        errdefer storage.deinit(allocator);
        storage.len = capacity;
        const columns = storage.slice();
        @memset(columns.items(.first_queued), false);
        @memset(columns.items(.second_queued), false);
        return .{ .allocator = allocator, .storage = storage, .owner = owner };
    }

    /// After owner join and all publishers (including their final wake) have left.
    pub fn deinit(self: *Control) void {
        std.debug.assert(!self.batch_active);
        self.owner.deinit(self.allocator);
        self.storage.deinit(self.allocator);
        self.* = undefined;
    }

    /// Call after publishing the lane payload. Coalescing never consumes that payload.
    pub fn notify(self: *Control, lane_index: usize) void {
        self.mutex.lockUncancelable(std.Options.debug_io);
        const columns = self.storage.slice();
        const queued = if (self.phase == 0) columns.items(.first_queued) else columns.items(.second_queued);
        const notify_owner = self.pending == 0;
        if (!queued[lane_index]) {
            const pending = if (self.phase == 0) columns.items(.first) else columns.items(.second);
            pending[self.pending] = lane_index;
            queued[lane_index] = true;
            self.pending += 1;
        }
        self.mutex.unlock(std.Options.debug_io);
        // One wake covers the whole FIFO; publications before takeBatch join that batch.
        if (notify_owner) self.wake();
    }

    /// Backend remains alive through owner join and the last publisher's wake.
    pub fn wake(self: *Control) void {
        self.owner.loop.wake() catch compat.process.terminateFailure();
    }

    /// Owner only; release this batch before taking another. Later publications use the other buffer.
    pub fn takeBatch(self: *Control) Batch {
        std.debug.assert(!self.batch_active);
        self.mutex.lockUncancelable(std.Options.debug_io);
        defer self.mutex.unlock(std.Options.debug_io);
        const columns = self.storage.slice();
        const pending = if (self.phase == 0) columns.items(.first) else columns.items(.second);
        const batch: Batch = .{ .control = self, .items = pending[0..self.pending], .phase = self.phase };
        self.pending = 0;
        self.phase ^= 1;
        self.batch_active = true;
        return batch;
    }
};
