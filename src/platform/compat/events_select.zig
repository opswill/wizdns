// Capability selection with acknowledged native retirement before portable fallback.
const std = @import("std");
const api = @import("events.zig");
const socket = @import("socket.zig");
const Poll = @import("events_poll.zig").Native;

fn initPoll(allocator: std.mem.Allocator, capacity: usize, ownership: ?api.SharedOwnership) !Poll {
    return if (ownership) |shared| Poll.initShared(shared) else Poll.init(allocator, capacity);
}

/// Owner-thread operations are serialized externally. Only wake may run concurrently.
/// Switching retires kernel registrations, never business sockets or logical tokens.
/// Caller records stay exclusive and stable through native teardown; key zero is wake-only.
pub fn Selection(comptime Preferred: type) type {
    const supports_fallback = Preferred != Poll and
        (!@hasDecl(Preferred, "supports_runtime_fallback") or Preferred.supports_runtime_fallback);

    if (!supports_fallback) {
        return struct {
            const Self = @This();
            pub const Record = void;
            implementation: union(enum) { preferred: Preferred, poll: Poll },
            fallback_reason: ?anyerror = null,
            wake_pending: std.atomic.Value(bool) = .init(false),

            pub fn init(allocator: std.mem.Allocator, records: []Record, ownership: ?api.SharedOwnership) !Self {
                const capacity = records.len + 1;
                if (Preferred == Poll) return .{
                    .implementation = .{ .poll = try initPoll(allocator, capacity, ownership) },
                    .fallback_reason = error.UnsupportedEventBackend,
                };
                const preferred = Preferred.init(allocator, capacity) catch |err| {
                    if (err != error.UnsupportedEventBackend) return err;
                    return .{
                        .implementation = .{ .poll = try initPoll(allocator, capacity, ownership) },
                        .fallback_reason = err,
                    };
                };
                return .{ .implementation = .{ .preferred = preferred } };
            }

            pub fn deinit(self: *Self, allocator: std.mem.Allocator) void {
                switch (self.implementation) {
                    inline else => |*implementation| implementation.deinit(allocator),
                }
            }

            pub fn update(self: *Self, fd: socket.socket_t, key: usize, interest: api.Interest, state: *usize) !void {
                switch (self.implementation) {
                    inline else => |*implementation| return implementation.update(fd, key, interest, state),
                }
            }

            pub fn remove(self: *Self, fd: socket.socket_t, key: usize, state: *usize) !bool {
                switch (self.implementation) {
                    inline else => |*implementation| return implementation.remove(fd, key, state),
                }
            }

            pub fn wait(self: *Self, output: []api.NativeEvent, timeout_ms: i32) !usize {
                if (output.len == 0) return error.EmptyEventBuffer;
                const count = switch (self.implementation) {
                    inline else => |*implementation| try implementation.wait(output, timeout_ms),
                };
                if (count > output.len) return error.InvalidEventCount;
                for (output[0..count]) |event| if (event.key == 0) {
                    // Sequential consistency orders clearing the coalesced wake flag before the caller checks published work.
                    self.wake_pending.store(false, .seq_cst);
                    break;
                };
                return count;
            }

            pub fn info(self: *const Self) api.BackendInfo {
                return .{
                    .kind = switch (self.implementation) {
                        .preferred => Preferred.kind,
                        .poll => Poll.kind,
                    },
                    .fallback_reason = self.fallback_reason,
                    .migrating = false,
                };
            }

            pub fn wake(self: *Self) !void {
                if (self.wake_pending.swap(true, .seq_cst)) return;
                switch (self.implementation) {
                    inline else => |*implementation| implementation.wake() catch |err| {
                        self.wake_pending.store(false, .seq_cst);
                        return err;
                    },
                }
            }
        };
    }

    return struct {
        const Self = @This();
        const none = std.math.maxInt(usize);
        pub const Record = struct {
            prev: usize = none,
            next: usize = none,
            fd: socket.socket_t = undefined,
            interest: api.Interest = .{},
            live: bool = false,
            admitted: bool = false,
            removing: bool = false,
            retirement_requested: bool = false,
            state: usize = 0,
            in_replacement: bool = false,
            caller_state: ?*usize = null,
        };
        implementation: union(enum) { preferred: Preferred, poll: Poll },
        fallback_reason: ?anyerror = null,
        allocator: std.mem.Allocator,
        records: []Record,
        ownership: ?api.SharedOwnership,
        live_head: usize = none,
        replacement: ?Poll = null,
        migration_error: ?anyerror = null,
        wake_mutex: std.Io.Mutex = .init,
        wake_pending: bool = false,

        pub fn init(allocator: std.mem.Allocator, records: []Record, ownership: ?api.SharedOwnership) !Self {
            if (ownership == null) @memset(records, .{});
            const capacity = records.len + 1;
            const preferred = Preferred.init(allocator, capacity) catch |err| {
                if (err != error.UnsupportedEventBackend) return err;
                return .{
                    .implementation = .{ .poll = try initPoll(allocator, capacity, ownership) },
                    .fallback_reason = err,
                    .allocator = allocator,
                    .records = &.{},
                    .ownership = ownership,
                };
            };
            return .{ .implementation = .{ .preferred = preferred }, .allocator = allocator, .records = records, .ownership = ownership };
        }

        pub fn deinit(self: *Self, allocator: std.mem.Allocator) void {
            if (self.replacement) |*replacement| replacement.deinit(allocator);
            switch (self.implementation) {
                inline else => |*implementation| implementation.deinit(allocator),
            }
            while (self.live_head != none) self.clearRecord(self.live_head);
        }

        pub fn update(self: *Self, fd: socket.socket_t, key: usize, interest: api.Interest, state: *usize) !void {
            if (self.migration_error) |err| return err;
            if (self.ownership) |shared| if (key == 0 or !shared.contains(key - 1)) return error.InvalidEventRegistration;
            switch (self.implementation) {
                .poll => |*implementation| return implementation.update(fd, key, interest, state),
                .preferred => |*implementation| {
                    const record = try self.recordAt(key);
                    if (record.live and (record.fd != fd or record.removing or record.caller_state != state)) return error.InvalidEventRegistration;
                    const was_live = record.live;
                    record.fd = fd;
                    if (!was_live) self.linkRecord(key - 1);
                    record.caller_state = state;
                    if (self.replacement) |*replacement| {
                        if (!record.in_replacement) state.* = 0;
                        replacement.update(fd, key, interest, state) catch |err| {
                            if (!was_live) self.clearRecord(key - 1);
                            return err;
                        };
                        record.in_replacement = true;
                        record.admitted = true;
                        record.interest = interest;
                        return;
                    }
                    implementation.update(fd, key, interest, &record.state) catch |err| {
                        if (err != error.UnsupportedSocketProvider) {
                            if (!was_live) self.clearRecord(key - 1);
                            return err;
                        }
                        // Preserve the old interest if fallback preparation fails.
                        const previous_interest = record.interest;
                        const previous_admitted = record.admitted;
                        record.interest = interest;
                        record.admitted = true;
                        self.prepareFallback() catch |prepare_error| {
                            if (self.replacement == null) {
                                record.interest = previous_interest;
                                record.admitted = previous_admitted;
                                if (!was_live) self.clearRecord(key - 1);
                            }
                            return prepare_error;
                        };
                        return;
                    };
                    record.admitted = true;
                    record.interest = interest;
                    state.* = record.state;
                },
            }
        }

        pub fn remove(self: *Self, fd: socket.socket_t, key: usize, state: *usize) !bool {
            if (self.ownership) |shared| if (key == 0 or !shared.contains(key - 1)) return error.InvalidEventRegistration;
            switch (self.implementation) {
                .poll => |*implementation| return implementation.remove(fd, key, state),
                .preferred => |*implementation| {
                    const record = try self.recordAt(key);
                    if (!record.live) {
                        state.* = 0;
                        return true;
                    }
                    if (record.fd != fd or record.caller_state != state) return error.InvalidEventRegistration;
                    if (self.replacement) |*replacement| {
                        if (record.in_replacement) {
                            _ = try replacement.remove(fd, key, state);
                            record.in_replacement = false;
                        }
                    }
                    if (!record.retirement_requested and record.state != 0) {
                        if (try implementation.remove(fd, key, &record.state)) record.state = 0;
                        record.retirement_requested = true;
                    }
                    record.removing = true;
                    if (record.state != 0) return false;
                    self.clearRecord(key - 1);
                    state.* = 0;
                    return true;
                },
            }
        }

        fn recordAt(self: *Self, key: usize) !*Record {
            if (key == 0 or key > self.records.len) return error.InvalidEventRegistration;
            return &self.records[key - 1];
        }

        fn linkRecord(self: *Self, index: usize) void {
            const record = &self.records[index];
            record.live = true;
            record.next = self.live_head;
            if (self.live_head != none) self.records[self.live_head].prev = index;
            self.live_head = index;
        }

        fn clearRecord(self: *Self, index: usize) void {
            const record = &self.records[index];
            if (record.prev != none) self.records[record.prev].next = record.next else self.live_head = record.next;
            if (record.next != none) self.records[record.next].prev = record.prev;
            record.* = .{};
        }

        fn prepareFallback(self: *Self) !void {
            var replacement = try initPoll(self.allocator, self.records.len + 1, self.ownership);
            errdefer if (self.replacement == null) {
                replacement.deinit(self.allocator);
                var cursor = self.live_head;
                while (cursor != none) {
                    const record = &self.records[cursor];
                    cursor = record.next;
                    record.in_replacement = false;
                    record.caller_state.?.* = record.state;
                }
            };
            var cursor = self.live_head;
            while (cursor != none) {
                const key = cursor + 1;
                const record = &self.records[cursor];
                cursor = record.next;
                if (!record.admitted or record.removing) continue;
                // Poll keeps the final caller state after the selection view is detached.
                const state = record.caller_state.?;
                state.* = 0;
                try replacement.update(record.fd, key, record.interest, state);
                record.in_replacement = true;
            }
            try replacement.prepareInput();
            self.replacement = replacement;
            self.fallback_reason = error.UnsupportedSocketProvider;
            cursor = self.live_head;
            while (cursor != none) {
                const key = cursor + 1;
                const record = &self.records[cursor];
                cursor = record.next;
                if (record.state == 0 or record.retirement_requested) continue;
                const detached = self.implementation.preferred.remove(record.fd, key, &record.state) catch |err| {
                    // Keep both backends and all registration storage on uncertain retirement.
                    self.migration_error = err;
                    return err;
                };
                record.retirement_requested = true;
                if (detached) record.state = 0;
            }
        }

        fn finishFallback(self: *Self) !bool {
            if (self.replacement == null) return false;
            var cursor = self.live_head;
            while (cursor != none) {
                const record = &self.records[cursor];
                if (record.state != 0) return false;
                cursor = record.next;
            }
            // Producers either wake the old backend before this lock or the new one
            // afterwards. One explicit new wake carries all old coalesced notifications.
            self.wake_mutex.lockUncancelable(std.Options.debug_io);
            defer self.wake_mutex.unlock(std.Options.debug_io);
            try self.replacement.?.wake();
            self.wake_pending = true;
            self.implementation.preferred.deinit(self.allocator);
            self.implementation = .{ .poll = self.replacement.? };
            self.replacement = null;
            while (self.live_head != none) self.clearRecord(self.live_head);
            self.records = &.{};
            return true;
        }

        pub fn wait(self: *Self, output: []api.NativeEvent, timeout_ms: i32) !usize {
            if (output.len == 0) return error.EmptyEventBuffer;
            if (self.migration_error) |err| return err;
            _ = try self.finishFallback();
            const count = switch (self.implementation) {
                .poll => |*implementation| {
                    const count = try implementation.wait(output, timeout_ms);
                    if (count > output.len) return error.InvalidEventCount;
                    for (output[0..count]) |event| if (event.key == 0) {
                        self.consumeWake();
                        break;
                    };
                    return count;
                },
                .preferred => |*implementation| try implementation.wait(output, timeout_ms),
            };
            if (count > output.len) return error.InvalidEventCount;
            var written: usize = 0;
            for (output[0..count]) |event| {
                if (event.key == 0) {
                    self.consumeWake();
                    output[written] = event;
                    written += 1;
                    continue;
                }
                if (event.key > self.records.len) return error.InvalidEventKey;
                if (self.ownership) |shared| if (!shared.contains(event.key - 1)) return error.UnknownRegistration;
                const record = &self.records[event.key - 1];
                if (!record.live) return error.UnknownRegistration;
                if (event.detached) {
                    if (!record.retirement_requested or record.state == 0) return error.UnexpectedRetirement;
                    record.state = 0;
                    if (!record.removing) continue;
                    self.clearRecord(event.key - 1);
                } else if (self.replacement != null) continue;
                output[written] = event;
                written += 1;
            }
            _ = try self.finishFallback();
            return written;
        }

        /// Owner-only; report the backend still receiving events until retirement finishes.
        pub fn info(self: *const Self) api.BackendInfo {
            return .{
                .kind = switch (self.implementation) {
                    .preferred => Preferred.kind,
                    .poll => Poll.kind,
                },
                .fallback_reason = self.fallback_reason,
                .migrating = self.replacement != null,
            };
        }

        pub fn wake(self: *Self) !void {
            self.wake_mutex.lockUncancelable(std.Options.debug_io);
            defer self.wake_mutex.unlock(std.Options.debug_io);
            if (self.wake_pending) return;
            switch (self.implementation) {
                inline else => |*implementation| try implementation.wake(),
            }
            self.wake_pending = true;
        }

        fn consumeWake(self: *Self) void {
            self.wake_mutex.lockUncancelable(std.Options.debug_io);
            defer self.wake_mutex.unlock(std.Options.debug_io);
            // Earlier publications belong to this returned wake; later ones arm the next.
            // The caller consumes published work only after wait returns.
            self.wake_pending = false;
        }
    };
}
