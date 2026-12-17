// Shared stable QUIC stream slots with owner-local connection indices and no retained per-connection backing.
const std = @import("std");
const stream_ids = @import("quic_stream_ids.zig");
const intrusive_list = @import("../intrusive_list.zig");
const Tree = std.Treap(i64, std.math.order);
pub const Node = Tree.Node;

pub fn Storage(comptime State: type) type {
    return struct {
        const Self = @This();
        allocator: std.mem.Allocator,
        records: []State,
        ids: stream_ids.Storage,
        free: ?*State,
        used: usize = 0,
        rejected: u64 = 0,
        mutex: std.Io.Mutex = .init,

        pub fn init(allocator: std.mem.Allocator, capacity: usize) !Self {
            if (capacity == 0) return error.InvalidCapacity;
            const records = try allocator.alloc(State, capacity);
            errdefer allocator.free(records);
            const ids = try stream_ids.Storage.init(allocator, capacity);
            for (records, 0..) |*state, i| state.free_next = if (i + 1 < capacity) &records[i + 1] else null;
            return .{ .allocator = allocator, .records = records, .free = &records[0], .ids = ids };
        }

        /// Every connection has ended protocol borrowing and returned its streams.
        pub fn deinit(self: *Self) void {
            std.debug.assert(self.used == 0);
            self.ids.deinit();
            self.allocator.free(self.records);
            self.* = undefined;
        }

        pub fn acquire(self: *Self, conn: *anyopaque, stream_id: i64) !*State {
            self.mutex.lockUncancelable(std.Options.debug_io);
            const state = self.free orelse {
                self.rejected += 1;
                self.mutex.unlock(std.Options.debug_io);
                return error.CapacityExceeded;
            };
            self.free = state.free_next;
            self.used += 1;
            self.mutex.unlock(std.Options.debug_io);
            state.* = State.init(self.allocator, conn, stream_id);
            return state;
        }

        pub fn release(self: *Self, state: *State) void {
            std.debug.assert(state.active_link.prev == null and state.active_link.next == null);
            // Payload cleanup may release query references; it must not hold the shared pool lock.
            state.deinit();
            self.mutex.lockUncancelable(std.Options.debug_io);
            defer self.mutex.unlock(std.Options.debug_io);
            state.free_next = self.free;
            self.free = state;
            self.used -= 1;
        }

        pub fn snapshot(self: *Self) struct { capacity: usize, used: usize, rejected: u64 } {
            self.mutex.lockUncancelable(std.Options.debug_io);
            defer self.mutex.unlock(std.Options.debug_io);
            return .{ .capacity = self.records.len, .used = self.used, .rejected = self.rejected };
        }
    };
}

pub fn Index(comptime State: type) type {
    return struct {
        const Self = @This();
        storage: *Storage(State),
        tree: Tree = .{},
        ids: stream_ids.Index,
        active: intrusive_list.List(State, "active_link") = .{},

        pub fn init(storage: *Storage(State)) Self {
            return .{ .storage = storage, .ids = .init(&storage.ids) };
        }

        pub fn get(self: *Self, stream_id: i64) ?*State {
            const node = self.tree.getEntryFor(stream_id).node orelse return null;
            return @alignCast(@fieldParentPtr("index_node", node));
        }

        pub fn acquire(self: *Self, conn: *anyopaque, stream_id: i64) !*State {
            var entry = self.tree.getEntryFor(stream_id);
            if (entry.node) |node| return @alignCast(@fieldParentPtr("index_node", node));
            if ((@as(u64, @bitCast(stream_id)) & 3) == 0) try self.ids.open(@intCast(stream_id >> 2));
            const state = try self.storage.acquire(conn, stream_id);
            entry.set(&state.index_node);
            self.active.push(state);
            return state;
        }

        pub fn remove(self: *Self, stream_id: i64) ?*State {
            var entry = self.tree.getEntryFor(stream_id);
            const node = entry.node orelse return null;
            const state: *State = @alignCast(@fieldParentPtr("index_node", node));
            entry.set(null);
            self.active.remove(state);
            return state;
        }

        pub fn deinit(self: *Self) void {
            self.ids.deinit();
            while (self.active.head) |state| {
                _ = self.remove(state.stream_id);
                self.storage.release(state);
            }
        }

        pub const Iterator = struct {
            next_state: ?*State,
            pub fn next(self: *Iterator) ?*State {
                const state = self.next_state orelse return null;
                self.next_state = state.active_link.next;
                return state;
            }
        };

        pub fn iterator(self: *const Self) Iterator {
            return .{ .next_state = self.active.head };
        }
    };
}
