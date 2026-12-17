// Owner-thread object scheduling and socket retirement with generation-checked identities.
const std = @import("std");
const compat_atomic = @import("../platform/mod.zig").compat.atomic;
const compat = @import("../platform/mod.zig").compat;
const events = compat.events;
const socket = compat.socket;
const deadline_queue = @import("intrusive_deadline_queue.zig");

pub const ObjectId = struct { slot: u32, generation: u32 };
pub const WatchId = struct {
    slot: u32,
    generation: u32,

    fn registration(self: WatchId) events.RegistrationId {
        return .{ .slot = self.slot, .token = @as(u64, self.generation) << 32 | self.slot };
    }
};
pub const Reasons = packed struct { work: bool = false, io: bool = false, closed: bool = false, timer: bool = false };
pub const ReadyObject = struct { id: ObjectId, reasons: Reasons };
pub const WatchEvent = struct { id: WatchId, result: union(enum) { ready: events.Flags, closed: void, detached: socket.socket_t } };

/// All methods except wake run on the owning thread. Backend follows compat.events;
/// it retains failed native registrations until unregister acknowledges retirement.
/// Caller initializes each object payload and ends its references before releaseObject.
pub fn OwnerLoop(comptime Backend: type, comptime Payload: type) type {
    return struct {
        const Self = @This();
        const none = std.math.maxInt(u32);
        const Object = struct {
            generation: u32 = 1,
            watch_head: u32 = none,
            event_head: u32 = none,
            event_tail: u32 = none,
            next: u32 = none,
            prev: u32 = none,
            queued: bool = false,
            reasons: Reasons = .{},
            deadline_link: deadline_queue.Node(@This()) = .{},
        };
        const ObjectStorage = std.MultiArrayList(struct { object: Object, payload: Payload, owner: compat_atomic.Value(u64) });
        pub const Storage = struct {
            allocator: std.mem.Allocator,
            columns: ObjectStorage,
            watch_columns: WatchStorage,
            poll_storage: *events.PollStorage,
            free_watch: u32 = 0,
            watches_used: usize = 0,
            free: u32 = 0,
            used: usize = 0,
            users: usize = 0,
            incarnation: u64 = 0,
            mutex: std.Io.Mutex = .init,

            pub fn init(allocator: std.mem.Allocator, capacity: u32, watch_capacity: u32) !Storage {
                if (capacity == 0 or capacity == none or watch_capacity == 0 or watch_capacity == none) return error.InvalidCapacity;
                var columns = try ObjectStorage.initCapacity(allocator, capacity);
                errdefer columns.deinit(allocator);
                columns.len = capacity;
                const slice = columns.slice();
                for (slice.items(.object), 0..) |*object, i| object.* = .{ .next = if (i + 1 < capacity) @intCast(i + 1) else none };
                for (slice.items(.owner)) |*owner| owner.* = .init(0);
                var watch_columns = try WatchStorage.initCapacity(allocator, watch_capacity);
                errdefer watch_columns.deinit(allocator);
                watch_columns.len = watch_capacity;
                const watches = watch_columns.slice();
                for (watches.items(.watch), 0..) |*watch, i| watch.* = .{ .next = if (i + 1 < watch_capacity) @intCast(i + 1) else none };
                for (watches.items(.owner)) |*owner| owner.* = .init(0);
                if (Backend.Record != void) @memset(watches.items(.registration), .{});
                if (Backend.NativeRecord != void) @memset(watches.items(.selection), .{});
                return .{ .allocator = allocator, .columns = columns, .watch_columns = watch_columns, .poll_storage = try events.PollStorage.create(allocator, watch_capacity) };
            }

            /// Every borrowing owner has stopped and returned its objects.
            pub fn deinit(self: *Storage) void {
                std.debug.assert(self.used == 0 and self.watches_used == 0 and self.users == 0);
                self.poll_storage.destroy();
                self.watch_columns.deinit(self.allocator);
                self.columns.deinit(self.allocator);
                self.* = undefined;
            }

            fn takeWatch(self: *Storage) !u32 {
                self.mutex.lockUncancelable(std.Options.debug_io);
                defer self.mutex.unlock(std.Options.debug_io);
                const index = self.free_watch;
                if (index == none) return error.CapacityExceeded;
                self.free_watch = self.watch_columns.items(.watch)[index].next;
                self.watches_used += 1;
                return index;
            }

            fn putWatch(self: *Storage, index: u32) void {
                const columns = self.watch_columns.slice();
                columns.items(.owner)[index].store(0, .release);
                self.mutex.lockUncancelable(std.Options.debug_io);
                defer self.mutex.unlock(std.Options.debug_io);
                const watch = &columns.items(.watch)[index];
                self.watches_used -= 1;
                if (watch.generation == std.math.maxInt(u32)) return;
                watch.generation += 1;
                watch.next = self.free_watch;
                self.free_watch = index;
            }

            fn attach(self: *Storage) !u64 {
                self.mutex.lockUncancelable(std.Options.debug_io);
                defer self.mutex.unlock(std.Options.debug_io);
                self.incarnation = try std.math.add(u64, self.incarnation, 1);
                self.users += 1;
                return self.incarnation;
            }

            fn detach(self: *Storage) void {
                self.mutex.lockUncancelable(std.Options.debug_io);
                defer self.mutex.unlock(std.Options.debug_io);
                self.users -= 1;
            }

            fn takeObject(self: *Storage) !u32 {
                self.mutex.lockUncancelable(std.Options.debug_io);
                defer self.mutex.unlock(std.Options.debug_io);
                const index = self.free;
                if (index == none) return error.CapacityExceeded;
                self.free = self.columns.items(.object)[index].next;
                self.used += 1;
                return index;
            }

            fn putObject(self: *Storage, index: u32) void {
                const slice = self.columns.slice();
                slice.items(.owner)[index].store(0, .release);
                self.mutex.lockUncancelable(std.Options.debug_io);
                defer self.mutex.unlock(std.Options.debug_io);
                const object = &slice.items(.object)[index];
                self.used -= 1;
                // Exhausted generations remain unavailable to every owner.
                if (object.generation == std.math.maxInt(u32)) return;
                object.generation += 1;
                object.next = self.free;
                self.free = index;
            }
        };
        const Backing = union(enum) {
            owned: Storage,
            shared: *Storage,

            fn storage(self: *Backing) *Storage {
                return switch (self.*) {
                    .owned => |*value| value,
                    .shared => |value| value,
                };
            }
        };
        const SocketIndex = std.Treap(socket.socket_t, std.math.order);
        const Watch = struct {
            fd_node: SocketIndex.Node = undefined,
            generation: u32 = 1,
            state: enum { free, adopted, active, registration_failed, removing, closed, detached } = .free,
            object: ObjectId = undefined,
            next: u32 = none,
            prev: u32 = none,
            retire_next: u32 = none,
            event_next: u32 = none,
            event_queued: bool = false,
            registered: bool = false,
            interest: ?events.Interest = null,
            pending: events.Flags = .{},
            terminal_seen: bool = false,
            failure_seen: bool = false,
            retire_queued: bool = false,
            detach_requested: bool = false,

            fn nativeInterest(self: *const Watch, interest: events.Interest) events.Interest {
                var effective = interest;
                effective.terminal = interest.terminal and !self.terminal_seen;
                return effective;
            }
        };
        const WatchStorage = std.MultiArrayList(struct { watch: Watch, registration: Backend.Record, selection: Backend.NativeRecord, owner: compat_atomic.Value(u64) });
        allocator: std.mem.Allocator,
        backend: Backend,
        backing: Backing,
        object_owners: []compat_atomic.Value(u64),
        incarnation: u64,
        objects: []Object,
        payloads: []Payload,
        watches: []Watch,
        batch: []events.Event,
        watch_owners: []compat_atomic.Value(u64),
        by_fd: SocketIndex = .{},
        ready_head: u32 = none,
        ready_tail: u32 = none,
        retire_head: u32 = none,
        object_count: usize = 0,
        watch_count: usize = 0,
        ready_count: usize = 0,
        retiring_count: usize = 0,
        deadlines: deadline_queue.Queue(Object) = .{},
        faulted: bool = false,
        metric_instance: @import("wait_metrics.zig").Instance = .{},
        wait_metrics: ?*@import("wait_metrics.zig").WaitMetrics = null,

        pub fn init(allocator: std.mem.Allocator, object_capacity: u32, watch_capacity: u32) !Self {
            return initWithStorage(allocator, .{ .owned = try Storage.init(allocator, object_capacity, watch_capacity) });
        }

        /// Borrow shared stable objects, watches and native records until deinit.
        pub fn initShared(allocator: std.mem.Allocator, storage: *Storage) !Self {
            return initWithStorage(allocator, .{ .shared = storage });
        }

        fn initWithStorage(allocator: std.mem.Allocator, input: Backing) !Self {
            var backing = input;
            errdefer if (backing == .owned) backing.owned.deinit();
            const storage = backing.storage();
            const incarnation = try storage.attach();
            errdefer storage.detach();
            const object_slice = storage.columns.slice();
            const objects = object_slice.items(.object);
            const watch_slice = storage.watch_columns.slice();
            const watches = watch_slice.items(.watch);
            const watch_owners = watch_slice.items(.owner);
            const batch = try allocator.alloc(events.Event, @min(watches.len + 1, events.MAX_BATCH_EVENTS));
            errdefer allocator.free(batch);
            return .{ .allocator = allocator, .backend = try Backend.init(allocator, watch_slice.items(.registration), watch_slice.items(.selection), .{ .owners = watch_owners, .incarnation = incarnation, .poll_storage = storage.poll_storage }), .backing = backing, .object_owners = object_slice.items(.owner), .incarnation = incarnation, .objects = objects, .payloads = object_slice.items(.payload), .watches = watches, .watch_owners = watch_owners, .batch = batch };
        }

        /// Only after protocols release their objects and publishers stop calling wake.
        pub fn deinit(self: *Self) void {
            std.debug.assert(self.object_count == 0 and self.watch_count == 0 and self.ready_count == 0 and self.retiring_count == 0);
            self.metric_instance.deinit();
            self.backend.deinit();
            std.debug.assert(self.deadlines.len() == 0);
            std.debug.assert(self.by_fd.root == null);
            self.allocator.free(self.batch);
            self.backing.storage().detach();
            if (self.backing == .owned) self.backing.owned.deinit();
            self.* = undefined;
        }

        /// Attach before sharing the owner; the metrics must outlive this loop.
        pub fn attachWaitMetrics(self: *Self, metrics: *@import("wait_metrics.zig").WaitMetrics) void {
            std.debug.assert(self.wait_metrics == null);
            self.wait_metrics = metrics;
            _ = metrics.watches.fetchAdd(self.watch_count, .monotonic);
            _ = metrics.ready_objects.fetchAdd(self.ready_count, .monotonic);
            _ = metrics.retiring_watches.fetchAdd(self.retiring_count, .monotonic);
            self.metric_instance = @import("wait_metrics.zig").Instance.init(metrics, .{});
            self.refreshBackendMetrics();
        }

        fn refreshBackendMetrics(self: *Self) void {
            if (self.wait_metrics == null) return;
            if (@hasDecl(Backend, "info")) {
                const info = self.backend.info();
                self.metric_instance.update(.{ .backend = switch (info.kind) {
                    inline else => |kind| @field(@import("wait_metrics.zig").Backend, @tagName(kind)),
                }, .fallback = @import("wait_metrics.zig").fallbackReason(info.fallback_reason), .migrating = info.migrating });
            }
        }

        pub fn createObject(self: *Self) !ObjectId {
            if (self.faulted) return error.OwnerFaulted;
            const index = try self.backing.storage().takeObject();
            const object = &self.objects[index];
            object.* = .{ .generation = object.generation };
            self.object_owners[index].store(self.incarnation, .release);
            self.object_count += 1;
            return .{ .slot = index, .generation = object.generation };
        }

        /// Caller first releases all non-socket references; pending socket closes prohibit removal.
        pub fn releaseObject(self: *Self, id: ObjectId) !void {
            const object = try self.objectAt(id);
            if (object.watch_head != none) return error.ObjectHasWatches;
            self.deadlines.remove(object);
            if (object.queued) self.unqueue(id.slot);
            self.object_count -= 1;
            self.backing.storage().putObject(id.slot);
        }

        /// Success transfers socket ownership; errors leave it with the caller. No kernel call.
        pub fn adoptSocket(self: *Self, object_id: ObjectId, fd: socket.socket_t) !WatchId {
            if (self.faulted) return error.OwnerFaulted;
            const object = try self.objectAt(object_id);
            var entry = self.by_fd.getEntryFor(fd);
            if (entry.node != null) return error.DuplicateSocket;
            const index = try self.backing.storage().takeWatch();
            const watch = &self.watches[index];
            watch.* = .{ .generation = watch.generation, .state = .adopted, .object = object_id, .next = object.watch_head };
            if (watch.next != none) self.watches[watch.next].prev = index;
            object.watch_head = index;
            const id: WatchId = .{ .slot = index, .generation = watch.generation };
            entry.set(&watch.fd_node);
            self.watch_owners[index].store(self.incarnation, .release);
            self.watch_count += 1;
            if (self.wait_metrics) |metrics| _ = metrics.watches.fetchAdd(1, .monotonic);
            return id;
        }

        /// Current fd ownership includes retirement until physical close or detach delivery.
        pub fn objectForSocket(self: *Self, fd: socket.socket_t) ?ObjectId {
            const node = self.by_fd.getEntryFor(fd).node orelse return null;
            const watch: *Watch = @fieldParentPtr("fd_node", node);
            return watch.object;
        }

        /// Borrow valid only on this owner and until closeSocket or detachSocket.
        pub fn borrowSocket(self: *Self, id: WatchId) !socket.socket_t {
            if (self.faulted) return error.OwnerFaulted;
            const watch = try self.watchAt(id);
            if (watch.state != .adopted and watch.state != .active) return error.SocketClosing;
            return watch.fd_node.key;
        }

        pub fn setInterest(self: *Self, id: WatchId, interest: events.Interest) !void {
            if (self.faulted) return error.OwnerFaulted;
            const watch = try self.watchAt(id);
            if (watch.state != .adopted and watch.state != .active) return error.SocketClosing;
            if (watch.interest) |old| if (std.meta.eql(old, interest)) return;
            const resumed = if (watch.interest) |old|
                (interest.read and !old.read) or (interest.write and !old.write)
            else
                interest.read or interest.write;
            defer self.refreshBackendMetrics();
            // A failed native update may have changed only part of the watch.
            // Do not allow cached interest or old readiness to keep driving I/O.
            errdefer {
                watch.state = .registration_failed;
                watch.interest = null;
                watch.pending = .{};
            }
            if (!watch.registered) {
                // Matching capacities reserve this WatchId slot even if native registration fails.
                watch.registered = true;
                try self.backend.register(watch.fd_node.key, id.registration(), watch.nativeInterest(interest));
            } else try self.backend.modify(watch.fd_node.key, id.registration(), watch.nativeInterest(interest));
            watch.interest = interest;
            watch.pending.read = watch.pending.read and interest.read;
            watch.pending.write = watch.pending.write and interest.write;
            watch.pending.terminal = watch.pending.terminal and interest.terminal;
            watch.state = .active;
            // Newly enabled directions may already have buffered data; disabling a
            // direction does not create work in the directions that stayed enabled.
            if (resumed) try self.schedule(watch.object, .{ .work = true });
        }

        /// Logical close immediately revokes I/O; physical close waits for retirement in wait().
        /// Cancels a pending detach, including an unconsumed detached event.
        /// Backend errors propagate, retaining the record for fatal shutdown handling.
        pub fn closeSocket(self: *Self, id: WatchId) !void {
            defer self.refreshBackendMetrics();
            if (self.faulted) return error.OwnerFaulted;
            const watch = try self.watchAt(id);
            watch.detach_requested = false;
            if (watch.state == .removing or watch.state == .closed) return;
            if (watch.state == .detached) {
                socket.close(watch.fd_node.key);
                self.unindexSocket(id.slot);
                watch.state = .closed;
                return;
            }
            try self.beginRemoval(id, watch);
        }

        /// Revoke I/O and retire the native registration. Ownership transfers only when
        /// nextWatchEvent returns detached; until then closeSocket can cancel the transfer.
        /// A closing watch cannot be detached. Repeating an in-flight detach is harmless.
        pub fn detachSocket(self: *Self, id: WatchId) !void {
            defer self.refreshBackendMetrics();
            if (self.faulted) return error.OwnerFaulted;
            const watch = try self.watchAt(id);
            if (watch.detach_requested) return;
            if (watch.state == .removing or watch.state == .closed) return error.SocketClosing;
            watch.detach_requested = true;
            try self.beginRemoval(id, watch);
        }

        fn beginRemoval(self: *Self, id: WatchId, watch: *Watch) !void {
            watch.state = .removing;
            self.retiring_count += 1;
            if (self.wait_metrics) |metrics| _ = metrics.retiring_watches.fetchAdd(1, .monotonic);
            watch.pending = .{};
            if (watch.registered) {
                self.backend.unregister(watch.fd_node.key, id.registration()) catch |err| {
                    self.faulted = true;
                    return err;
                };
            } else {
                watch.retire_queued = true;
                watch.retire_next = self.retire_head;
                self.retire_head = id.slot;
            }
        }

        pub fn schedule(self: *Self, id: ObjectId, reasons: Reasons) !void {
            if (self.faulted) return error.OwnerFaulted;
            const object = try self.objectAt(id);
            object.reasons.work = object.reasons.work or reasons.work;
            object.reasons.io = object.reasons.io or reasons.io;
            object.reasons.closed = object.reasons.closed or reasons.closed;
            object.reasons.timer = object.reasons.timer or reasons.timer;
            if (object.queued) return;
            object.queued = true;
            self.ready_count += 1;
            if (self.wait_metrics) |metrics| _ = metrics.ready_objects.fetchAdd(1, .monotonic);
            object.prev = self.ready_tail;
            object.next = none;
            if (self.ready_tail != none) self.objects[self.ready_tail].next = id.slot else self.ready_head = id.slot;
            self.ready_tail = id.slot;
        }

        pub fn nextReady(self: *Self) ?ReadyObject {
            if (self.faulted) return null;
            if (self.ready_head == none) return null;
            const index = self.ready_head;
            const object = &self.objects[index];
            const result: ReadyObject = .{ .id = .{ .slot = index, .generation = object.generation }, .reasons = object.reasons };
            self.unqueue(index);
            object.reasons = .{};
            return result;
        }

        /// FIFO, coalesced per watch; revoked readiness is skipped without scanning idle watches.
        /// Closed/detached notification releases the watch slot; protocols must drain all events.
        /// Detached transfers socket ownership to the caller, which must close or adopt it.
        pub fn nextWatchEvent(self: *Self, id: ObjectId) !?WatchEvent {
            if (self.faulted) return error.OwnerFaulted;
            const object = try self.objectAt(id);
            while (object.event_head != none) {
                const index = object.event_head;
                const watch = &self.watches[index];
                object.event_head = watch.event_next;
                if (object.event_head == none) object.event_tail = none;
                watch.event_next = none;
                watch.event_queued = false;
                const watch_id: WatchId = .{ .slot = index, .generation = watch.generation };
                if (watch.state == .closed or watch.state == .detached) {
                    const result: WatchEvent = .{ .id = watch_id, .result = if (watch.state == .detached) .{ .detached = watch.fd_node.key } else .closed };
                    if (watch.state == .detached) self.unindexSocket(index);
                    if (watch.prev != none) self.watches[watch.prev].next = watch.next else object.watch_head = watch.next;
                    if (watch.next != none) self.watches[watch.next].prev = watch.prev;
                    watch.state = .free;
                    self.watch_count -= 1;
                    self.retiring_count -= 1;
                    if (self.wait_metrics) |metrics| {
                        _ = metrics.watches.fetchSub(1, .monotonic);
                        _ = metrics.retiring_watches.fetchSub(1, .monotonic);
                    }
                    self.backing.storage().putWatch(index);
                    return result;
                }
                if (watch.pending.read or watch.pending.write or watch.pending.terminal or watch.pending.failed) {
                    const flags = watch.pending;
                    watch.pending = .{};
                    return .{ .id = watch_id, .result = .{ .ready = flags } };
                }
            }
            return null;
        }

        /// Collect the whole native batch before exposing protocol work. Never sleeps with local work.
        /// Returns whether a native wake was received; the caller then drains its mailbox.
        pub fn wait(self: *Self, timeout_ms: i32) !bool {
            defer self.refreshBackendMetrics();
            if (self.faulted) return error.OwnerFaulted;
            var timeout = timeout_ms;
            if (self.deadlines.peek()) |entry| {
                const now = compat.time.monotonicNs();
                const remaining = entry.deadline_link.deadline_ns -| now;
                const timer_timeout = compat.time.pollTimeoutMs(remaining);
                timeout = if (timeout < 0) timer_timeout else @min(timeout, timer_timeout);
            }
            if (self.wait_metrics) |metrics| metrics.begin(self.watch_count + 1, if (@hasDecl(Backend, "info")) switch (self.backend.info().kind) {
                inline else => |kind| @field(@import("wait_metrics.zig").Backend, @tagName(kind)),
            } else .unknown);
            const count = self.backend.wait(self.batch, if (self.ready_head != none or self.retire_head != none) 0 else timeout) catch |err| {
                if (self.wait_metrics) |metrics| metrics.end(null);
                self.faulted = true;
                return err;
            };
            if (self.wait_metrics) |metrics| metrics.end(count);
            var woke = false;
            for (self.batch[0..count]) |event| switch (event) {
                .wake => woke = true,
                .ready => |ready| {
                    const id = decode(ready.token);
                    const watch = self.watchAt(id) catch continue;
                    if (watch.state != .active) continue;
                    const terminal = ready.flags.terminal and !watch.terminal_seen;
                    const failed = ready.flags.failed and !watch.failure_seen;
                    watch.terminal_seen = watch.terminal_seen or terminal;
                    watch.failure_seen = watch.failure_seen or failed;
                    // Latching delivery alone leaves terminal-only level watches spinning in wait.
                    // Isolate a single watch's modify failure so one broken fd cannot fault the whole loop.
                    if (terminal) self.backend.modify(watch.fd_node.key, id.registration(), watch.nativeInterest(watch.interest.?)) catch {
                        watch.state = .registration_failed;
                        watch.interest = null;
                        watch.failure_seen = true;
                        watch.pending = .{ .failed = true };
                        self.queueWatchEvent(id.slot);
                        try self.schedule(watch.object, .{ .io = true });
                        continue;
                    };
                    if (!ready.flags.read and !ready.flags.write and !terminal and !failed) continue;
                    watch.pending.read = watch.pending.read or ready.flags.read;
                    watch.pending.write = watch.pending.write or ready.flags.write;
                    watch.pending.terminal = watch.pending.terminal or terminal;
                    watch.pending.failed = watch.pending.failed or failed;
                    self.queueWatchEvent(id.slot);
                    try self.schedule(watch.object, .{ .io = true });
                },
                .detached => |token| {
                    const id = decode(token);
                    const watch = self.watchAt(id) catch continue;
                    // Acknowledged retirement stays idempotent until closed is consumed.
                    if (watch.retire_queued) continue;
                    if (watch.state != .removing) {
                        self.faulted = true;
                        return error.UnexpectedRetirement;
                    }
                    watch.retire_queued = true;
                    watch.retire_next = self.retire_head;
                    self.retire_head = id.slot;
                },
            };
            while (self.retire_head != none) {
                const index = self.retire_head;
                const watch = &self.watches[index];
                self.retire_head = watch.retire_next;
                if (watch.detach_requested) {
                    watch.state = .detached;
                } else {
                    socket.close(watch.fd_node.key);
                    self.unindexSocket(index);
                    watch.state = .closed;
                }
                self.queueWatchEvent(index);
                try self.schedule(watch.object, .{ .closed = true });
            }
            const now = compat.time.monotonicNs();
            while (self.deadlines.peek()) |entry| {
                if (entry.deadline_link.deadline_ns > now) break;
                const expired: ObjectId = .{ .slot = @intCast(entry.deadline_link.seq), .generation = entry.generation };
                _ = self.deadlines.pop();
                try self.schedule(expired, .{ .timer = true });
            }
            return woke;
        }

        /// Absolute monotonic nanoseconds. null and UINT64_MAX mean no deadline.
        /// Replacing/canceling also revokes an expired notification not yet dispatched.
        pub fn setDeadline(self: *Self, id: ObjectId, deadline_ns: ?u64) !void {
            if (self.faulted) return error.OwnerFaulted;
            const object = try self.objectAt(id);
            object.reasons.timer = false;
            if (object.queued and !object.reasons.work and !object.reasons.io and !object.reasons.closed) self.unqueue(id.slot);
            if (deadline_ns) |deadline| {
                if (deadline != std.math.maxInt(u64)) {
                    self.deadlines.upsert(object, deadline, id.slot);
                    return;
                }
            }
            self.deadlines.remove(object);
        }

        /// Caller must keep publisher lifetime until this call returns.
        pub fn wake(self: *Self) !void {
            try self.backend.wake();
        }

        fn queueWatchEvent(self: *Self, index: u32) void {
            const watch = &self.watches[index];
            if (watch.event_queued) return;
            const object = &self.objects[watch.object.slot];
            watch.event_queued = true;
            watch.event_next = none;
            if (object.event_tail != none) self.watches[object.event_tail].event_next = index else object.event_head = index;
            object.event_tail = index;
        }

        fn unindexSocket(self: *Self, index: u32) void {
            const watch = &self.watches[index];
            var entry = self.by_fd.getEntryFor(watch.fd_node.key);
            std.debug.assert(entry.node == &watch.fd_node);
            entry.set(null);
        }

        /// Owner identity is checked before reading shared metadata or payload.
        pub fn objectForSlot(self: *const Self, slot: usize) ?ObjectId {
            if (slot >= self.objects.len or self.object_owners[slot].load(.acquire) != self.incarnation) return null;
            return .{ .slot = @intCast(slot), .generation = self.objects[slot].generation };
        }

        fn objectAt(self: *Self, id: ObjectId) !*Object {
            const current = self.objectForSlot(id.slot) orelse return error.StaleObject;
            if (current.generation != id.generation) return error.StaleObject;
            return &self.objects[id.slot];
        }
        fn watchAt(self: *Self, id: WatchId) !*Watch {
            if (id.slot >= self.watches.len or self.watch_owners[id.slot].load(.acquire) != self.incarnation) return error.StaleWatch;
            const watch = &self.watches[id.slot];
            if (watch.state == .free or watch.generation != id.generation) return error.StaleWatch;
            return watch;
        }
        fn decode(token: u64) WatchId {
            return .{ .slot = @truncate(token), .generation = @truncate(token >> 32) };
        }
        fn unqueue(self: *Self, index: u32) void {
            const object = &self.objects[index];
            if (object.prev != none) self.objects[object.prev].next = object.next else self.ready_head = object.next;
            if (object.next != none) self.objects[object.next].prev = object.prev else self.ready_tail = object.prev;
            object.queued = false;
            self.ready_count -= 1;
            if (self.wait_metrics) |metrics| _ = metrics.ready_objects.fetchSub(1, .monotonic);
            object.prev = none;
            object.next = none;
        }
    };
}
