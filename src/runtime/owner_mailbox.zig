// Bounded owner messages with per-operation cancel/terminal reservations and publisher lifetimes.
const metrics = @import("metrics.zig");
const std = @import("std");
const compat_atomic = @import("../platform/mod.zig").compat.atomic;
const compat_time = @import("../platform/mod.zig").compat.time;
const LifetimeGate = @import("lifetime_gate.zig").LifetimeGate;

var incarnation_counter: compat_atomic.Value(u64) = .init(0);

/// Process-local destination identity; exhaustion fails instead of reusing an incarnation.
pub fn nextIncarnation() !u64 {
    var current = incarnation_counter.load(.monotonic);
    while (true) {
        const next = std.math.add(u64, current, 1) catch return error.IncarnationExhausted;
        current = incarnation_counter.cmpxchgWeak(current, next, .monotonic, .monotonic) orelse return next;
    }
}

/// One consumer; payload types and cleanup belong to the protocol domain.
/// Every successful publication transfers the payload, even when wake_error is set.
/// Wake errors require lifecycle failure handling, never publication rollback/retry.
/// All publications target the same owner waker; it must outlive mailbox deinit.
/// Use noreturn for unsupported categories. Without terminal messages, the owner
/// delivers completion directly and releases only after domain cleanup.
/// State is owned by the ticket; locked operations require the mailbox mutex.
pub fn Mailbox(comptime Submit: type, comptime Cancel: type, comptime Terminal: type, comptime State: type) type {
    if (Submit == noreturn and Cancel == noreturn and Terminal == noreturn) @compileError("mailbox requires a message payload");
    return struct {
        const message_kinds: usize = @intFromBool(Terminal != noreturn) + @as(usize, @intFromBool(Submit != noreturn)) + @as(usize, @intFromBool(Cancel != noreturn));
        const Self = @This();
        const none = std.math.maxInt(u32);
        pub const Ticket = struct { incarnation: u64, slot: u32, generation: u32 };
        pub const Message = struct {
            ticket: Ticket,
            payload: union(enum) { submit: Submit, cancel: Cancel, terminal: Terminal },
        };
        pub const Published = struct { ticket: Ticket, wake_error: ?anyerror };
        pub const ControlResult = union(enum) {
            /// Duplicate, stale, or cancellation after terminal; caller still owns payload.
            ignored,
            /// Ownership transferred, including when notification failed.
            published: ?anyerror,
        };
        /// Move-only retained delivery capability. Keep it through payload cleanup and
        /// the final wake; never cache domain pointers using only this mailbox lease.
        pub const Receiver = struct {
            mailbox: ?*Self,
            ticket: Ticket,

            /// Ignored/error retains payload ownership; published transfers it even on wake failure.
            /// Neither operation releases this capability: cleanup must finish before deinit.
            pub fn complete(self: *Receiver, value: Terminal, waker: anytype) !ControlResult {
                const mailbox = self.mailbox orelse return error.ReceiverReleased;
                return mailbox.publishRetained(.{ .ticket = self.ticket, .payload = .{ .terminal = value } }, waker);
            }

            pub fn cancel(self: *Receiver, value: Cancel, waker: anytype) !ControlResult {
                const mailbox = self.mailbox orelse return error.ReceiverReleased;
                return mailbox.publishRetained(.{ .ticket = self.ticket, .payload = .{ .cancel = value } }, waker);
            }

            /// Derive a child from an existing qualification, including during stop.
            pub fn retain(self: *const Receiver) !Receiver {
                const mailbox = self.mailbox orelse return error.ReceiverReleased;
                try mailbox.publishers.retain();
                return .{ .mailbox = mailbox, .ticket = self.ticket };
            }

            pub fn deinit(self: *Receiver) void {
                const mailbox = self.mailbox orelse return;
                self.mailbox = null;
                mailbox.publishers.release();
            }
        };
        const Slot = struct {
            owner_state: State = undefined,
            incarnation: u64 = 0,
            generation: u32 = 1,
            next: u32 = none,
            live: bool = false,
            local_admission: bool = false,
            canceled: bool = false,
            terminal: bool = false,
            pending: u2 = 0,
        };
        const EnqueuedSubmit = struct { ticket: Ticket, notify: bool };
        const QueuedMessage = struct { message: Message = undefined, enqueued_ns: u64 = 0, next: usize = std.math.maxInt(usize) };

        /// Shared by destinations of the same domain; a skewed owner may use every slot.
        /// Destinations and their publishers must drain before storage is destroyed.
        pub const Storage = struct {
            allocator: std.mem.Allocator,
            slots: []Slot,
            messages: []QueuedMessage,
            free_head: u32 = 0,
            message_count: usize = 0,
            message_peak: usize = 0,
            mutex: std.Io.Mutex = .init,

            pub fn init(allocator: std.mem.Allocator, capacity: u32) !Storage {
                if (capacity == 0 or capacity == none) return error.InvalidCapacity;
                const message_capacity = try std.math.mul(usize, capacity, message_kinds);
                const slots = try allocator.alloc(Slot, capacity);
                errdefer allocator.free(slots);
                for (slots, 0..) |*slot, i| slot.* = .{ .next = if (i + 1 < slots.len) @intCast(i + 1) else none };
                return .{ .allocator = allocator, .slots = slots, .messages = try allocator.alloc(QueuedMessage, message_capacity) };
            }

            pub fn deinit(self: *Storage) void {
                for (self.slots) |slot| std.debug.assert(!slot.live);
                self.allocator.free(self.messages);
                self.allocator.free(self.slots);
                self.* = undefined;
            }
        };
        storage: *Storage,
        owns_storage: bool = false,
        incarnation: u64,
        slots: []Slot,
        mutex: *std.Io.Mutex,
        message_head: usize = std.math.maxInt(usize),
        message_tail: usize = std.math.maxInt(usize),
        message_count: usize = 0,
        published_pending: std.atomic.Value(usize) = .init(0),
        message_dropped: usize = 0,
        publishers: LifetimeGate = .{},
        live: usize = 0,
        stopping: bool = false,

        pub fn init(allocator: std.mem.Allocator, capacity: u32, incarnation: u64) !Self {
            const storage = try allocator.create(Storage);
            errdefer allocator.destroy(storage);
            storage.* = try Storage.init(allocator, capacity);
            errdefer storage.deinit();
            var self = try initShared(storage, incarnation);
            self.owns_storage = true;
            return self;
        }

        pub fn initShared(storage: *Storage, incarnation: u64) !Self {
            if (incarnation == 0) return error.InvalidIncarnation;
            return .{ .storage = storage, .incarnation = incarnation, .slots = storage.slots, .mutex = &storage.mutex };
        }

        pub fn deinit(self: *Self) void {
            _ = self.publishers.close();
            self.publishers.waitDrained();
            std.debug.assert(self.stopping and self.live == 0 and self.message_count == 0);
            if (self.owns_storage) {
                const allocator = self.storage.allocator;
                self.storage.deinit();
                allocator.destroy(self.storage);
            }
            self.* = undefined;
        }

        /// Errors precede publication and retain caller ownership. Waker must expose wake() !void.
        pub fn submit(self: *Self, value: Submit, waker: anytype) !Published {
            if (!try self.publishers.acquire()) return error.Stopping;
            defer self.publishers.release();
            const queued = try self.enqueueSubmit(value);
            return .{ .ticket = queued.ticket, .wake_error = if (queued.notify) wake(waker) else null };
        }

        /// Atomic submission plus retained qualification; errors precede publication.
        /// The returned receiver protects storage through caller cleanup and final wake.
        pub fn submitReceiver(self: *Self, value: Submit, waker: anytype) !struct { receiver: Receiver, wake_error: ?anyerror } {
            if (!try self.publishers.acquire()) return error.Stopping;
            errdefer self.publishers.release();
            const queued = try self.enqueueSubmit(value);
            return .{ .receiver = .{ .mailbox = self, .ticket = queued.ticket }, .wake_error = if (queued.notify) wake(waker) else null };
        }

        fn enqueueSubmit(self: *Self, value: Submit) !EnqueuedSubmit {
            self.mutex.lockUncancelable(std.Options.debug_io);
            defer self.mutex.unlock(std.Options.debug_io);
            return self.enqueueSubmitLocked(value);
        }

        fn enqueueSubmitLocked(self: *Self, value: Submit) !EnqueuedSubmit {
            if (self.stopping) return error.Stopping;
            if (self.storage.free_head == none) return error.CapacityExceeded;
            const index = self.storage.free_head;
            const slot = &self.slots[index];
            const ticket: Ticket = .{ .incarnation = self.incarnation, .slot = index, .generation = slot.generation };
            const notify = self.message_count == 0;
            try self.enqueue(.{ .ticket = ticket, .payload = .{ .submit = value } });
            self.storage.free_head = slot.next;
            slot.* = .{ .generation = slot.generation, .incarnation = self.incarnation, .live = true, .pending = 1 };
            self.live += 1;
            return .{ .ticket = ticket, .notify = notify };
        }

        pub fn submitReceiverLocked(self: *Self, value: Submit) !Receiver {
            if (!try self.publishers.acquire()) return error.Stopping;
            errdefer self.publishers.release();
            const queued = try self.enqueueSubmitLocked(value);
            return .{ .mailbox = self, .ticket = queued.ticket };
        }

        pub fn stateAtLocked(self: *Self, ticket: Ticket) ?*State {
            const slot = self.slotAt(ticket) orelse return null;
            return &slot.owner_state;
        }

        pub fn cancelRetainedLocked(self: *Self, ticket: Ticket, value: Cancel) !bool {
            const slot = self.slotAt(ticket) orelse return false;
            if (slot.terminal or slot.canceled) return false;
            try self.enqueue(.{ .ticket = ticket, .payload = .{ .cancel = value } });
            slot.pending += 1;
            slot.canceled = true;
            return true;
        }

        pub fn canceledLocked(self: *Self, ticket: Ticket) bool {
            return if (self.slotAt(ticket)) |slot| slot.canceled else false;
        }

        /// Owner-local admission before handing work to another owner. No submit message
        /// or wake is needed because this owner already owns the operation.
        pub fn reserveReceiver(self: *Self) !Receiver {
            if (!try self.publishers.acquire()) return error.Stopping;
            errdefer self.publishers.release();
            self.mutex.lockUncancelable(std.Options.debug_io);
            defer self.mutex.unlock(std.Options.debug_io);
            if (self.stopping) return error.Stopping;
            if (self.storage.free_head == none) return error.CapacityExceeded;
            const index = self.storage.free_head;
            const slot = &self.slots[index];
            const ticket: Ticket = .{ .incarnation = self.incarnation, .slot = index, .generation = slot.generation };
            self.storage.free_head = slot.next;
            slot.* = .{ .generation = slot.generation, .incarnation = self.incarnation, .live = true, .local_admission = true };
            self.live += 1;
            return .{ .mailbox = self, .ticket = ticket };
        }

        /// Owner only: rollback before work was handed off, after releasing the receiver.
        /// Never use this for a submitted operation, even if no completion has arrived yet.
        pub fn abandon(self: *Self, ticket: Ticket) !void {
            self.mutex.lockUncancelable(std.Options.debug_io);
            defer self.mutex.unlock(std.Options.debug_io);
            const slot = self.slotAt(ticket) orelse return error.StaleTicket;
            if (!slot.local_admission or slot.terminal or slot.canceled or slot.pending != 0) return error.OperationPending;
            self.recycle(ticket, slot);
        }

        /// Acquire before handing work to another owner, while this destination is
        /// externally alive. Stop prevents new leases; existing leases can deliver/drop.
        pub fn retainReceiver(self: *Self, ticket: Ticket) !Receiver {
            if (!try self.publishers.acquire()) return error.Stopping;
            errdefer self.publishers.release();
            self.mutex.lockUncancelable(std.Options.debug_io);
            defer self.mutex.unlock(std.Options.debug_io);
            if (self.stopping) return error.Stopping;
            const slot = self.slotAt(ticket) orelse return error.StaleTicket;
            if (slot.terminal) return error.OperationCompleted;
            return .{ .mailbox = self, .ticket = ticket };
        }

        pub fn cancel(self: *Self, ticket: Ticket, value: Cancel, waker: anytype) !ControlResult {
            return self.publishControl(.{ .ticket = ticket, .payload = .{ .cancel = value } }, waker);
        }

        pub fn complete(self: *Self, ticket: Ticket, value: Terminal, waker: anytype) !ControlResult {
            return self.publishControl(.{ .ticket = ticket, .payload = .{ .terminal = value } }, waker);
        }

        fn publishControl(self: *Self, message: Message, waker: anytype) !ControlResult {
            if (!try self.publishers.acquire()) return error.Stopping;
            defer self.publishers.release();
            return self.publishRetained(message, waker);
        }

        fn publishRetained(self: *Self, message: Message, waker: anytype) !ControlResult {
            var notify = false;
            {
                self.mutex.lockUncancelable(std.Options.debug_io);
                defer self.mutex.unlock(std.Options.debug_io);
                const slot = self.slotAt(message.ticket) orelse return .ignored;
                if (slot.terminal) return .ignored;
                switch (message.payload) {
                    .cancel => if (slot.canceled) return .ignored,
                    .terminal => {},
                    .submit => unreachable,
                }
                notify = self.message_count == 0;
                try self.enqueue(message);
                slot.pending += 1;
                switch (message.payload) {
                    .cancel => slot.canceled = true,
                    .terminal => slot.terminal = true,
                    .submit => unreachable,
                }
            }
            return .{ .published = if (notify) wake(waker) else null };
        }

        /// Independent of message capacity. Existing tickets may still publish their terminal.
        /// Notification errors are fatal lifecycle errors; stop remains set on failure.
        pub fn requestStop(self: *Self, waker: anytype) !void {
            if (!try self.publishers.acquire()) return error.Stopping;
            defer self.publishers.release();
            {
                self.mutex.lockUncancelable(std.Options.debug_io);
                defer self.mutex.unlock(std.Options.debug_io);
                if (self.stopping) return;
                self.stopping = true;
            }
            try waker.wake();
        }

        /// Owner only. Drain before waiting; a bounded batch left queued requires another
        /// nonblocking turn. Empty-to-nonempty publication wakes after it becomes visible;
        pub fn hasPending(self: *const Self) bool {
            return self.published_pending.load(.seq_cst) != 0;
        }

        /// messages joining the queued batch share that notification.
        pub fn drainTo(self: *Self, output: []Message) usize {
            if (output.len == 0 or self.published_pending.load(.seq_cst) == 0) return 0;
            self.mutex.lockUncancelable(std.Options.debug_io);
            defer self.mutex.unlock(std.Options.debug_io);
            return self.drainToLocked(output);
        }

        pub fn drainToLocked(self: *Self, output: []Message) usize {
            const count = @min(output.len, self.message_count);
            for (output[0..count]) |*message| {
                const queued = self.storage.messages[self.message_head];
                message.* = queued.message;
                self.message_head = queued.next;
                const slot = self.slotAt(message.ticket).?;
                std.debug.assert(slot.pending != 0);
                slot.pending -= 1;
            }
            self.message_count -= count;
            self.storage.message_count -= count;
            self.published_pending.store(self.message_count, .seq_cst);
            if (self.message_count == 0) self.message_tail = std.math.maxInt(usize);
            return count;
        }

        /// Owner only, after processing all dequeued messages for this ticket and
        /// releasing domain resources. Terminal dequeue alone does not release capacity.
        /// With Terminal == noreturn, the owner must finish direct sink delivery first.
        pub fn release(self: *Self, ticket: Ticket) !void {
            self.mutex.lockUncancelable(std.Options.debug_io);
            defer self.mutex.unlock(std.Options.debug_io);
            const slot = self.slotAt(ticket) orelse return error.StaleTicket;
            if ((Terminal != noreturn and !slot.terminal) or slot.pending != 0) return error.OperationPending;
            self.recycle(ticket, slot);
        }

        fn recycle(self: *Self, ticket: Ticket, slot: *Slot) void {
            slot.live = false;
            self.live -= 1;
            if (slot.generation == std.math.maxInt(u32)) return;
            slot.generation += 1;
            slot.next = self.storage.free_head;
            self.storage.free_head = ticket.slot;
        }

        /// Queue occupancy includes every published message category, not live reservations.
        pub fn queueStats(self: *Self) metrics.QueueMetrics {
            self.mutex.lockUncancelable(std.Options.debug_io);
            defer self.mutex.unlock(std.Options.debug_io);
            return .{
                .depth = self.message_count,
                .peak = self.storage.message_peak,
                .dropped = self.message_dropped,
                .max_len = self.storage.messages.len,
                .oldest_age_ms = if (self.message_count == 0) 0 else metrics.queueAgeMs(self.storage.messages[self.message_head].enqueued_ns),
            };
        }

        /// Owner snapshot, not a publisher-drain proof. Lifecycle must still call deinit.
        pub fn state(self: *Self) struct { stopping: bool, pending: usize, live: usize } {
            self.mutex.lockUncancelable(std.Options.debug_io);
            defer self.mutex.unlock(std.Options.debug_io);
            return .{ .stopping = self.stopping, .pending = self.message_count, .live = self.live };
        }

        fn slotAt(self: *Self, ticket: Ticket) ?*Slot {
            if (ticket.incarnation != self.incarnation or ticket.slot >= self.slots.len) return null;
            const slot = &self.slots[ticket.slot];
            return if (slot.live and slot.incarnation == self.incarnation and slot.generation == ticket.generation) slot else null;
        }

        fn enqueue(self: *Self, message: Message) !void {
            // Each supported category publishes at most once per live slot.
            if (self.message_count == self.storage.messages.len) {
                self.message_dropped += 1;
                return error.MailboxInvariant;
            }
            const kind: usize = switch (message.payload) {
                .submit => 0,
                .cancel => @intFromBool(Submit != noreturn),
                .terminal => @intFromBool(Submit != noreturn) + @as(usize, @intFromBool(Cancel != noreturn)),
            };
            const index = @as(usize, message.ticket.slot) * message_kinds + kind;
            self.storage.messages[index] = .{ .message = message, .enqueued_ns = compat_time.monotonicNs() };
            if (self.message_count == 0) {
                self.message_head = index;
            } else {
                self.storage.messages[self.message_tail].next = index;
            }
            self.message_tail = index;
            self.message_count += 1;
            self.storage.message_count += 1;
            self.storage.message_peak = @max(self.storage.message_peak, self.storage.message_count);
            self.published_pending.store(self.message_count, .seq_cst);
        }

        fn wake(waker: anytype) ?anyerror {
            waker.wake() catch |err| return err;
            return null;
        }
    };
}
