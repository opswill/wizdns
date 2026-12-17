// Listener-wide CID routes reserve connection ownership before creation and retain leases through final destruction.
const std = @import("std");
const quic = @import("../../transport/quic/runtime.zig");
const Capacity = @import("../../runtime/capacity.zig").Capacity;
const mailbox = @import("../../runtime/owner_mailbox.zig");

pub const Lease = struct { incarnation: u64, generation: u64, slot: u32, owner: u32 };

pub fn Routes(comptime Connection: type) type {
    return struct {
        const Self = @This();
        const none = std.math.maxInt(u32);
        const Phase = enum { free, pending, live, retiring };
        const Ends = struct { head: u32 = none, tail: u32 = none };
        const Slot = struct {
            generation: u64 = 0,
            owner: u32 = 0,
            phase: Phase = .free,
            connection: ?*Connection = null,
            keys: quic.ConnectionIds = .{},
            prev: u32 = none,
            next: u32 = none,
            next_free: u32 = none,
        };
        pub const Reservation = struct { lease: Lease, created: bool };
        pub const Resolution = union(enum) { pending, live: *Connection, retiring };

        /// Only this owner resolves connection pointers and mutates its live list.
        pub const Owner = struct {
            routes: *Self,
            id: u32,
            pending: Ends = .{},
            live: Ends = .{},

            pub fn resolve(self: *Owner, lease: Lease) ?Resolution {
                if (lease.owner != self.id) return null;
                self.routes.mutex.lockUncancelable(std.Options.debug_io);
                defer self.routes.mutex.unlock(std.Options.debug_io);
                const slot = self.routes.slotAt(lease) catch return null;
                return switch (slot.phase) {
                    .pending => .pending,
                    .live => .{ .live = slot.connection.? },
                    .retiring => .retiring,
                    .free => unreachable,
                };
            }

            pub const Iterator = struct {
                owner: *Owner,
                next_slot: u32,
                pub fn next(self: *Iterator) ?*Connection {
                    if (self.next_slot == none) return null;
                    const slot = &self.owner.routes.slots[self.next_slot];
                    std.debug.assert(slot.owner == self.owner.id and slot.phase == .live);
                    self.next_slot = slot.next;
                    return slot.connection.?;
                }
            };

            pub fn iterator(self: *Owner) Iterator {
                return .{ .owner = self, .next_slot = self.live.head };
            }

            /// Router publications have stopped; this owner has finished creating connections.
            pub fn clearPending(self: *Owner) void {
                self.routes.mutex.lockUncancelable(std.Options.debug_io);
                defer self.routes.mutex.unlock(std.Options.debug_io);
                while (self.pending.head != none) self.routes.releaseSlot(self.pending.head);
            }
        };

        allocator: std.mem.Allocator,
        capacity: *Capacity,
        incarnation: u64,
        generation: u64 = 0,
        slots: []Slot,
        owners: []Owner,
        index: std.HashMapUnmanaged(quic.CidKey, u32, quic.CidKeyContext, std.hash_map.default_max_load_percentage),
        free: u32 = 0,
        used: usize = 0,
        stopping: bool = false,
        mutex: std.Io.Mutex = .init,

        pub fn create(allocator: std.mem.Allocator, capacity: *Capacity, owner_count: usize) !*Self {
            if (capacity.limit == 0 or owner_count == 0) return error.InvalidCapacity;
            _ = std.math.cast(u32, capacity.limit) orelse return error.CapacityExceeded;
            _ = std.math.cast(u32, owner_count) orelse return error.CapacityExceeded;
            const key_capacity = try std.math.mul(usize, capacity.limit, quic.MAX_CONNECTION_IDS);
            const self = try allocator.create(Self);
            errdefer allocator.destroy(self);
            const slots = try allocator.alloc(Slot, capacity.limit);
            errdefer allocator.free(slots);
            const owners = try allocator.alloc(Owner, owner_count);
            errdefer allocator.free(owners);
            var index: @FieldType(Self, "index") = .empty;
            errdefer index.deinit(allocator);
            try index.ensureTotalCapacity(allocator, std.math.cast(u32, key_capacity) orelse return error.CapacityExceeded);
            self.* = .{ .allocator = allocator, .capacity = capacity, .incarnation = try mailbox.nextIncarnation(), .slots = slots, .owners = owners, .index = index };
            for (slots, 0..) |*slot, i| slot.* = .{ .next_free = if (i + 1 < slots.len) @intCast(i + 1) else none };
            for (owners, 0..) |*owner, i| owner.* = .{ .routes = self, .id = @intCast(i) };
            return self;
        }

        /// All owners and their packet publishers have stopped and returned every connection lease.
        pub fn destroy(self: *Self) void {
            std.debug.assert(self.used == 0 and self.index.count() == 0);
            const allocator = self.allocator;
            self.index.deinit(allocator);
            allocator.free(self.owners);
            allocator.free(self.slots);
            allocator.destroy(self);
        }

        fn leaseFor(self: *Self, id: u32) Lease {
            const slot = &self.slots[id];
            return .{ .incarnation = self.incarnation, .generation = slot.generation, .slot = id, .owner = slot.owner };
        }

        fn slotAt(self: *Self, lease: Lease) !*Slot {
            if (lease.incarnation != self.incarnation or lease.slot >= self.slots.len) return error.InvalidRoute;
            const slot = &self.slots[lease.slot];
            if (slot.phase == .free or slot.generation != lease.generation or slot.owner != lease.owner) return error.InvalidRoute;
            return slot;
        }

        /// Router-safe: returned identity contains no connection pointer.
        pub fn lookup(self: *Self, key: quic.CidKey) ?Lease {
            self.mutex.lockUncancelable(std.Options.debug_io);
            defer self.mutex.unlock(std.Options.debug_io);
            return self.leaseFor(self.index.get(key) orelse return null);
        }

        /// Duplicate Initials keep the first owner and connection qualification.
        pub fn reserve(self: *Self, owner: u32, key: quic.CidKey) !Reservation {
            self.mutex.lockUncancelable(std.Options.debug_io);
            defer self.mutex.unlock(std.Options.debug_io);
            if (owner >= self.owners.len) return error.InvalidOwner;
            if (self.index.get(key)) |id| return .{ .lease = self.leaseFor(id), .created = false };
            if (self.stopping) return error.Stopping;
            const id = self.free;
            if (id == none) return error.CapacityExceeded;
            const generation = std.math.add(u64, self.generation, 1) catch return error.GenerationExhausted;
            if (!self.capacity.tryAcquire()) return error.ConnectionLimit;
            const slot = &self.slots[id];
            self.free = slot.next_free;
            slot.* = .{ .generation = generation, .owner = owner, .phase = .pending };
            self.generation = generation;
            slot.keys.append(key) catch unreachable;
            self.index.putAssumeCapacityNoClobber(key, id);
            self.used += 1;
            self.link(id);
            return .{ .lease = self.leaseFor(id), .created = true };
        }

        pub fn add(self: *Self, lease: Lease, key: quic.CidKey) !void {
            self.mutex.lockUncancelable(std.Options.debug_io);
            defer self.mutex.unlock(std.Options.debug_io);
            const slot = try self.slotAt(lease);
            if (slot.phase == .retiring) return error.RouteRetired;
            try self.addKey(lease.slot, slot, key);
        }

        fn addKey(self: *Self, id: u32, slot: *Slot, key: quic.CidKey) !void {
            if (self.index.contains(key)) return error.DuplicateConnectionId;
            try slot.keys.append(key);
            self.index.putAssumeCapacityNoClobber(key, id);
        }

        pub fn commit(self: *Self, lease: Lease, connection: *Connection, server_key: quic.CidKey) !void {
            self.mutex.lockUncancelable(std.Options.debug_io);
            defer self.mutex.unlock(std.Options.debug_io);
            const slot = try self.slotAt(lease);
            if (slot.phase != .pending) return error.InvalidRouteState;
            if (!quic.CidKeyContext.eql(.{}, slot.keys.keys[0], server_key)) try self.addKey(lease.slot, slot, server_key);
            self.unlink(lease.slot);
            slot.phase = .live;
            slot.connection = connection;
            self.link(lease.slot);
        }

        /// Late library callbacks cannot remove a CID that has since acquired another identity.
        pub fn remove(self: *Self, lease: Lease, key: quic.CidKey) void {
            self.mutex.lockUncancelable(std.Options.debug_io);
            defer self.mutex.unlock(std.Options.debug_io);
            const slot = self.slotAt(lease) catch return;
            // Initial retransmissions retain their route until the whole connection retires.
            if (slot.phase == .retiring or quic.CidKeyContext.eql(.{}, slot.keys.keys[0], key)) return;
            if (self.index.get(key)) |id| {
                if (id != lease.slot) return;
                _ = self.index.remove(key);
            }
            slot.keys.remove(key);
        }

        /// Withdraw all routing and list references before destroying the native connection.
        pub fn retire(self: *Self, lease: Lease) !void {
            self.mutex.lockUncancelable(std.Options.debug_io);
            defer self.mutex.unlock(std.Options.debug_io);
            const slot = try self.slotAt(lease);
            if (slot.phase == .retiring) return;
            self.unlink(lease.slot);
            self.clearKeys(slot);
            slot.connection = null;
            slot.phase = .retiring;
        }

        /// Pending creation failed, or the retired native object has now been destroyed.
        pub fn release(self: *Self, lease: Lease) !void {
            self.mutex.lockUncancelable(std.Options.debug_io);
            defer self.mutex.unlock(std.Options.debug_io);
            const slot = try self.slotAt(lease);
            if (slot.phase == .live) return error.RouteStillLive;
            self.releaseSlot(lease.slot);
        }

        fn releaseSlot(self: *Self, id: u32) void {
            const slot = &self.slots[id];
            if (slot.phase == .pending) self.unlink(id);
            self.clearKeys(slot);
            slot.* = .{ .next_free = self.free };
            self.free = id;
            self.used -= 1;
            self.capacity.release();
        }

        fn clearKeys(self: *Self, slot: *Slot) void {
            for (slot.keys.slice()) |key| _ = self.index.remove(key);
            slot.keys.len = 0;
        }

        fn ends(self: *Self, slot: *Slot) *Ends {
            const owner = &self.owners[slot.owner];
            return switch (slot.phase) {
                .pending => &owner.pending,
                .live => &owner.live,
                else => unreachable,
            };
        }

        fn link(self: *Self, id: u32) void {
            const slot = &self.slots[id];
            const list = self.ends(slot);
            slot.prev = list.tail;
            if (list.tail != none) self.slots[list.tail].next = id else list.head = id;
            list.tail = id;
        }

        fn unlink(self: *Self, id: u32) void {
            const slot = &self.slots[id];
            const list = self.ends(slot);
            if (slot.prev != none) self.slots[slot.prev].next = slot.next else list.head = slot.next;
            if (slot.next != none) self.slots[slot.next].prev = slot.prev else list.tail = slot.prev;
            slot.prev = none;
            slot.next = none;
        }

        pub fn requestStop(self: *Self) void {
            self.mutex.lockUncancelable(std.Options.debug_io);
            defer self.mutex.unlock(std.Options.debug_io);
            self.stopping = true;
        }

        pub fn snapshot(self: *Self) struct { capacity: usize, used: usize, keys: usize } {
            self.mutex.lockUncancelable(std.Options.debug_io);
            defer self.mutex.unlock(std.Options.debug_io);
            return .{ .capacity = self.slots.len, .used = self.used, .keys = self.index.count() };
        }
    };
}
