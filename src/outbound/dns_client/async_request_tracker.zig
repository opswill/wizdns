// Typed async request records with shared bounded storage and owner-local FIFO/deadline state.
const std = @import("std");
const async_driver = @import("async_driver.zig");

pub const Record = struct {
    token: async_driver.QueryToken = 0,
    handle: *anyopaque = undefined,
    deadline_ns: ?u64 = null,
    canceled: bool = false,
    prev: ?*Record = null,
    next: ?*Record = null,
};

/// State owns its payload; the shared storage manages stable links, identity and deadlines.
pub fn Records(comptime State: type) type {
    return struct {
        const Self = @This();
        pub const Storage = struct {
            allocator: std.mem.Allocator,
            mutex: std.Io.Mutex = .init,
            records: []State,
            free: ?*State,
            index: std.array_hash_map.Auto(Key, *State) = .empty,
            const Key = struct { owner: *Self, token: async_driver.QueryToken };

            pub fn init(allocator: std.mem.Allocator, capacity: usize) !Storage {
                std.debug.assert(capacity != 0);
                const records = try allocator.alloc(State, capacity);
                errdefer allocator.free(records);
                var index: std.array_hash_map.Auto(Key, *State) = .empty;
                errdefer index.deinit(allocator);
                try index.ensureTotalCapacity(allocator, capacity);
                for (records, 0..) |*record, i| record.* = .{ .next = if (i + 1 < capacity) &records[i + 1] else null };
                return .{ .allocator = allocator, .records = records, .free = &records[0], .index = index };
            }

            pub fn deinit(self: *Storage) void {
                std.debug.assert(self.index.count() == 0);
                var free_count: usize = 0;
                var next = self.free;
                while (next) |record| : (next = record.next) free_count += 1;
                std.debug.assert(free_count == self.records.len);
                self.index.deinit(self.allocator);
                self.allocator.free(self.records);
            }
        };

        storage: *Storage,
        owns_storage: bool,
        head: ?*State = null,
        tail: ?*State = null,
        count: usize = 0,
        next_deadline_ns: ?u64 = null,
        deadline_dirty: bool = false,

        pub fn initShared(storage: *Storage) Self {
            return .{ .storage = storage, .owns_storage = false };
        }

        pub fn initOwned(allocator: std.mem.Allocator, capacity: usize) !Self {
            const storage = try allocator.create(Storage);
            errdefer allocator.destroy(storage);
            storage.* = try Storage.init(allocator, capacity);
            return .{ .storage = storage, .owns_storage = true };
        }

        pub fn clear(self: *Self) void {
            while (self.head) |record| _ = self.remove(record.token);
        }

        pub fn deinit(self: *Self) void {
            self.clear();
            if (self.owns_storage) {
                const allocator = self.storage.allocator;
                self.storage.deinit();
                allocator.destroy(self.storage);
            }
        }

        pub fn reserve(self: *Self) !*State {
            self.storage.mutex.lockUncancelable(std.Options.debug_io);
            defer self.storage.mutex.unlock(std.Options.debug_io);
            const record = self.storage.free orelse return error.UpstreamBusy;
            self.storage.free = record.next;
            record.* = .{};
            return record;
        }

        pub fn releaseReserved(self: *Self, record: *State) void {
            self.storage.mutex.lockUncancelable(std.Options.debug_io);
            defer self.storage.mutex.unlock(std.Options.debug_io);
            record.next = self.storage.free;
            self.storage.free = record;
        }

        pub fn register(self: *Self, record: *State) void {
            self.storage.mutex.lockUncancelable(std.Options.debug_io);
            defer self.storage.mutex.unlock(std.Options.debug_io);
            const key: Storage.Key = .{ .owner = self, .token = record.token };
            std.debug.assert(!self.storage.index.contains(key));
            self.storage.index.putAssumeCapacityNoClobber(key, record);
            record.prev = self.tail;
            if (self.tail) |tail| tail.next = record else self.head = record;
            self.tail = record;
            self.count += 1;
            if (record.deadline_ns) |deadline| {
                if (self.next_deadline_ns == null or deadline < self.next_deadline_ns.?) self.next_deadline_ns = deadline;
            }
        }

        // Only this tracker's owner accesses its records; the lock protects the shared index.
        pub fn get(self: *Self, token: async_driver.QueryToken) ?*State {
            self.storage.mutex.lockUncancelable(std.Options.debug_io);
            defer self.storage.mutex.unlock(std.Options.debug_io);
            return self.storage.index.get(.{ .owner = self, .token = token });
        }

        pub fn remove(self: *Self, token: async_driver.QueryToken) ?State {
            self.storage.mutex.lockUncancelable(std.Options.debug_io);
            defer self.storage.mutex.unlock(std.Options.debug_io);
            const entry = self.storage.index.fetchSwapRemove(.{ .owner = self, .token = token }) orelse return null;
            const record = entry.value;
            const removed = record.*;
            if (record.prev) |prev| prev.next = record.next else self.head = record.next;
            if (record.next) |next| next.prev = record.prev else self.tail = record.prev;
            self.count -= 1;
            self.noteDeadlineRemoved(record.deadline_ns);
            record.next = self.storage.free;
            self.storage.free = record;
            return removed;
        }

        fn noteDeadlineRemoved(self: *Self, deadline: ?u64) void {
            if (self.count == 0) {
                self.next_deadline_ns = null;
                self.deadline_dirty = false;
            } else if (deadline != null and self.next_deadline_ns != null and deadline.? <= self.next_deadline_ns.?) {
                self.deadline_dirty = true;
            }
        }

        pub fn nextDeadline(self: *Self) ?u64 {
            if (self.deadline_dirty) {
                self.next_deadline_ns = null;
                var next = self.head;
                while (next) |record| : (next = record.next) {
                    if (record.canceled) continue;
                    const deadline = record.deadline_ns orelse continue;
                    if (self.next_deadline_ns == null or deadline < self.next_deadline_ns.?) self.next_deadline_ns = deadline;
                }
                self.deadline_dirty = false;
            }
            return self.next_deadline_ns;
        }
    };
}

pub fn registerReserved(self: anytype, record: *Record, req: anytype) void {
    record.* = .{ .token = req.token, .handle = req.handle, .deadline_ns = if (@hasField(@TypeOf(req), "deadline_ns")) req.deadline_ns else null };
    self.requests.register(record);
}

pub fn cancelByToken(self: anytype, token: async_driver.QueryToken) void {
    const record = self.requests.get(token) orelse return;
    if (!record.canceled) {
        record.canceled = true;
        self.requests.noteDeadlineRemoved(record.deadline_ns);
    }
    self.client.cancelAsync(@ptrCast(@alignCast(record.handle)));
}

pub fn cancelAll(self: anytype) void {
    var next = self.requests.head;
    while (next) |record| : (next = record.next) self.client.cancelAsync(@ptrCast(@alignCast(record.handle)));
}

pub fn discardUntrackedResult(allocator: anytype, result: anytype) void {
    switch (result) {
        .ready => |body| allocator.free(body),
        else => {},
    }
}

pub fn expireTimedOutToResponses(self: anytype, now_ns: u64, allocator: std.mem.Allocator, out: anytype) !bool {
    const nearest = self.requests.nextDeadline() orelse return false;
    if (now_ns < nearest) return false;
    var expired_any = false;
    var next = self.requests.head;
    while (next) |record| {
        next = record.next;
        if (record.canceled or now_ns < record.deadline_ns.?) continue;
        try out.ensureUnusedCapacity(allocator, 1);
        self.client.cancelAsync(@ptrCast(@alignCast(record.handle)));
        const removed = self.requests.remove(record.token).?;
        out.appendAssumeCapacity(.{ .token = removed.token, .err = error.Timeout });
        expired_any = true;
    }
    return expired_any;
}
