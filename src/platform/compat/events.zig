// Persistent native readiness registrations with explicit retirement acknowledgement.
const std = @import("std");
const compat_atomic = @import("atomic.zig");
const builtin = @import("builtin");
const socket = @import("socket.zig");
const Preferred = switch (builtin.os.tag) {
    .linux => @import("events_epoll.zig").Native,
    .windows => @import("events_windows.zig").Native,
    .macos, .ios, .tvos, .watchos, .visionos, .maccatalyst, .driverkit, .freebsd, .openbsd, .netbsd, .dragonfly => @import("events_kqueue.zig").Native,
    else => @import("events_poll.zig").Native,
};
pub const Kind = enum { epoll, kqueue, iocp, poll, wsapoll };
pub const BackendInfo = struct { kind: Kind, fallback_reason: ?anyerror, migrating: bool };
pub const Interest = packed struct { read: bool = false, write: bool = false, terminal: bool = true };
pub const Flags = packed struct { read: bool = false, write: bool = false, terminal: bool = false, failed: bool = false };
pub const RegistrationId = struct { slot: usize, token: u64 };
pub const Event = union(enum) { ready: struct { token: u64, flags: Flags }, detached: u64, wake: void };
pub const NativeEvent = struct { key: usize, flags: Flags = .{}, detached: bool = false };
pub const MAX_BATCH_EVENTS: usize = 64;
pub const SharedOwnership = struct {
    owners: []const compat_atomic.Value(u64),
    incarnation: u64,
    poll_storage: *PollStorage,

    pub fn contains(self: SharedOwnership, slot: usize) bool {
        return slot < self.owners.len and self.owners[slot].load(.acquire) == self.incarnation;
    }
};

pub const PollStorage = @import("events_poll.zig").Storage;
pub const Backend = EventBackend(Preferred);

/// Registration identity and retirement are shared by every platform implementation.
/// Native state addresses remain stable until removal is acknowledged and consumed.
pub fn EventBackend(comptime PreferredNative: type) type {
    const Native = @import("events_select.zig").Selection(PreferredNative);
    return struct {
        const Self = @This();
        const none = std.math.maxInt(usize);
        pub const NativeRecord = Native.Record;
        pub const Record = struct {
            fd: socket.socket_t = undefined,
            token: ?u64 = null,
            interest: Interest = .{},
            native_state: usize = 0,
            removing: bool = false,
            queued: bool = false,
            next: usize = none,
        };
        allocator: std.mem.Allocator,
        native: Native,
        records: []Record,
        ownership: ?SharedOwnership,
        active: usize = 0,
        raw: []NativeEvent,
        detached_head: usize = none,
        detached_tail: usize = none,

        /// Borrow stable caller columns; shared ownership isolates slots through native teardown.
        pub fn init(allocator: std.mem.Allocator, records: []Record, native_records: []NativeRecord, ownership: ?SharedOwnership) !Self {
            const capacity = records.len;
            if (capacity == 0 or capacity >= std.math.maxInt(u32)) return error.InvalidCapacity;
            std.debug.assert(records.len == native_records.len);
            if (ownership) |shared| {
                std.debug.assert(shared.owners.len == capacity and shared.incarnation != 0);
            } else @memset(records, .{});
            const raw = try allocator.alloc(NativeEvent, @min(capacity + 1, MAX_BATCH_EVENTS));
            errdefer allocator.free(raw);
            return .{ .allocator = allocator, .native = try Native.init(allocator, native_records, ownership), .records = records, .ownership = ownership, .raw = raw };
        }

        /// Call only after all detached events have been consumed and publishers stopped.
        pub fn deinit(self: *Self) void {
            std.debug.assert(self.active == 0 and self.detached_head == none);
            self.native.deinit(self.allocator);
            self.allocator.free(self.raw);
            self.* = undefined;
        }

        /// Caller owns a stable slot through detached delivery; token identifies its incarnation.
        /// Native registration errors retain the slot: unregister must still follow.
        pub fn register(self: *Self, fd: socket.socket_t, id: RegistrationId, interest: Interest) !void {
            if (id.slot >= self.records.len) return error.CapacityExceeded;
            if (self.ownership) |shared| if (!shared.contains(id.slot)) return error.UnknownRegistration;
            const record = &self.records[id.slot];
            if (record.token != null) return error.DuplicateRegistration;
            record.* = .{ .fd = fd, .token = id.token, .interest = interest };
            self.active += 1;
            try self.native.update(fd, id.slot + 1, interest, &record.native_state);
        }

        pub fn modify(self: *Self, fd: socket.socket_t, id: RegistrationId, interest: Interest) !void {
            const record = try self.recordAt(id);
            if (record.fd != fd or record.removing) return error.InvalidRegistration;
            try self.native.update(fd, id.slot + 1, interest, &record.native_state);
            record.interest = interest;
        }

        pub fn unregister(self: *Self, fd: socket.socket_t, id: RegistrationId) !void {
            const record = try self.recordAt(id);
            if (record.fd != fd) return error.InvalidRegistration;
            if (record.removing) return;
            if (try self.native.remove(fd, id.slot + 1, &record.native_state)) self.queueDetached(id.slot);
            record.removing = true;
        }

        /// No allocation; zero-sized output is rejected instead of dropping notifications.
        pub fn wait(self: *Self, output: []Event, timeout_ms: i32) !usize {
            if (output.len == 0) return error.EmptyEventBuffer;
            const batch = output[0..@min(output.len, MAX_BATCH_EVENTS)];
            // Drain OS events before recycling any record referenced by this batch.
            const count = if (self.detached_head != none) 0 else try self.native.wait(self.raw[0..@min(self.raw.len, batch.len)], timeout_ms);
            var written: usize = 0;
            for (self.raw[0..count]) |event| {
                if (event.key == 0) {
                    if (event.flags.failed or event.flags.terminal or event.detached) return error.EventWakeFailed;
                    batch[written] = .wake;
                    written += 1;
                    continue;
                }
                const index = event.key - 1;
                if (index >= self.records.len) return error.InvalidEventKey;
                if (self.ownership) |shared| if (!shared.contains(index)) return error.UnknownRegistration;
                const record = &self.records[index];
                const token = record.token orelse return error.UnknownRegistration;
                if (event.detached) {
                    if (!record.removing) return error.UnexpectedRetirement;
                    self.queueDetached(index);
                } else if (!record.removing) {
                    const flags: Flags = .{
                        .read = event.flags.read and record.interest.read,
                        .write = event.flags.write and record.interest.write,
                        .terminal = event.flags.terminal and record.interest.terminal,
                        .failed = event.flags.failed,
                    };
                    if (!flags.read and !flags.write and !flags.terminal and !flags.failed) continue;
                    batch[written] = .{ .ready = .{ .token = token, .flags = flags } };
                    written += 1;
                }
            }
            while (written < batch.len and self.detached_head != none) {
                const index = self.detached_head;
                const record = &self.records[index];
                self.detached_head = record.next;
                if (self.detached_head == none) self.detached_tail = none;
                batch[written] = .{ .detached = record.token.? };
                written += 1;
                record.* = .{};
                self.active -= 1;
            }
            return written;
        }

        /// Owner-thread snapshot for startup and transition diagnostics.
        pub fn info(self: *const Self) BackendInfo {
            return self.native.info();
        }

        /// Thread-safe; caller must hold publisher lifetime until this call returns.
        pub fn wake(self: *Self) !void {
            try self.native.wake();
        }

        fn recordAt(self: *Self, id: RegistrationId) !*Record {
            if (id.slot >= self.records.len) return error.UnknownRegistration;
            if (self.ownership) |shared| if (!shared.contains(id.slot)) return error.UnknownRegistration;
            const record = &self.records[id.slot];
            if (record.token == null or record.token.? != id.token) return error.UnknownRegistration;
            return record;
        }

        fn queueDetached(self: *Self, index: usize) void {
            const record = &self.records[index];
            if (record.queued) return;
            record.queued = true;
            record.next = none;
            if (self.detached_tail != none) self.records[self.detached_tail].next = index else self.detached_head = index;
            self.detached_tail = index;
        }
    };
}
