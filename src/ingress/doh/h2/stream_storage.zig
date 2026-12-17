// Listener-wide stable HTTP/2 stream slots retained through query completion and nghttp2 close.
const std = @import("std");
const StreamState = @import("stream_state.zig").StreamState;

pub const Storage = struct {
    allocator: std.mem.Allocator,
    records: []StreamState,
    free: ?*StreamState,
    used: usize = 0,
    rejected: u64 = 0,
    mutex: std.Io.Mutex = .init,

    pub fn init(allocator: std.mem.Allocator, capacity: usize) !Storage {
        if (capacity == 0) return error.InvalidCapacity;
        const records = try allocator.alloc(StreamState, capacity);
        for (records, 0..) |*record, i| record.free_next = if (i + 1 < capacity) &records[i + 1] else null;
        return .{ .allocator = allocator, .records = records, .free = &records[0] };
    }

    /// Owners have stopped and returned every receiving, querying and sending stream.
    pub fn deinit(self: *Storage) void {
        std.debug.assert(self.used == 0);
        self.allocator.free(self.records);
        self.* = undefined;
    }

    pub fn acquire(self: *Storage, stream_id: i32) !*StreamState {
        self.mutex.lockUncancelable(std.Options.debug_io);
        const state = self.free orelse {
            self.rejected += 1;
            self.mutex.unlock(std.Options.debug_io);
            return error.CapacityExceeded;
        };
        self.free = state.free_next;
        self.used += 1;
        self.mutex.unlock(std.Options.debug_io);
        state.* = StreamState.init(self.allocator, stream_id);
        return state;
    }

    pub fn release(self: *Storage, state: *StreamState) void {
        std.debug.assert(state.active_link.prev == null and state.active_link.next == null);
        // Buffer release and cancellation may call other owners; never hold the storage lock.
        state.deinit();
        self.mutex.lockUncancelable(std.Options.debug_io);
        defer self.mutex.unlock(std.Options.debug_io);
        state.free_next = self.free;
        self.free = state;
        self.used -= 1;
    }

    pub fn snapshot(self: *Storage) struct { capacity: usize, used: usize, rejected: u64 } {
        self.mutex.lockUncancelable(std.Options.debug_io);
        defer self.mutex.unlock(std.Options.debug_io);
        return .{ .capacity = self.records.len, .used = self.used, .rejected = self.rejected };
    }
};
