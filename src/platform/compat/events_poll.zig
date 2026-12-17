// Portable poll registrations share stable rows and lease exact contiguous input snapshots.
const std = @import("std");
const builtin = @import("builtin");
const api = @import("events.zig");
const socket = @import("socket.zig");
const poll = @import("poll.zig");
const Wakeup = @import("event_wakeup.zig").Wakeup;
// std.posix.POLL omits Linux POLLRDHUP; retain half-close observation while reads are paused.
const rdhup: poll.Events = if (builtin.os.tag == .linux) 0x2000 else if (builtin.os.tag != .windows and @hasDecl(std.posix.POLL, "RDHUP")) std.posix.POLL.RDHUP else 0;
const Row = struct {
    fd: socket.socket_t = undefined,
    interest: api.Interest = .{},
    state: ?*usize = null,
    position: usize = 0,
    prev: usize = 0,
    next: usize = 0,
};
const Inputs = std.MultiArrayList(struct { key: usize, input: poll.pollfd });

pub const Storage = struct {
    allocator: std.mem.Allocator,
    capacity: usize,
    rows: []Row = &.{},
    users: usize = 0,
    leased_rows: usize = 0,
    mutex: std.Io.Mutex = .init,

    pub fn create(allocator: std.mem.Allocator, capacity: usize) !*Storage {
        _ = try std.math.mul(usize, capacity, 2);
        const self = try allocator.create(Storage);
        self.* = .{ .allocator = allocator, .capacity = capacity };
        return self;
    }

    /// Every native poll borrower has stopped and returned its input snapshot.
    pub fn destroy(self: *Storage) void {
        std.debug.assert(self.users == 0 and self.leased_rows == 0);
        const allocator = self.allocator;
        allocator.free(self.rows);
        allocator.destroy(self);
    }

    fn attach(self: *Storage) !void {
        self.mutex.lockUncancelable(std.Options.debug_io);
        defer self.mutex.unlock(std.Options.debug_io);
        // Serialize first fallback preparation so concurrent owners do not allocate K rows each.
        if (self.users == 0 and self.rows.len == 0) {
            self.rows = try self.allocator.alloc(Row, self.capacity);
            @memset(self.rows, .{});
        }
        self.users += 1;
    }

    fn detach(self: *Storage) void {
        self.mutex.lockUncancelable(std.Options.debug_io);
        defer self.mutex.unlock(std.Options.debug_io);
        self.users -= 1;
    }

    fn reserve(self: *Storage, rows: usize) !Inputs {
        {
            self.mutex.lockUncancelable(std.Options.debug_io);
            defer self.mutex.unlock(std.Options.debug_io);
            // An owner with m registrations needs m+1 rows; idle owners use an inline wake row.
            if (rows > 2 * self.capacity - self.leased_rows) return error.CapacityExceeded;
            self.leased_rows += rows;
        }
        errdefer self.release(rows);
        var inputs = try Inputs.initCapacity(self.allocator, rows);
        inputs.len = rows;
        return inputs;
    }

    fn release(self: *Storage, rows: usize) void {
        self.mutex.lockUncancelable(std.Options.debug_io);
        defer self.mutex.unlock(std.Options.debug_io);
        self.leased_rows -= rows;
    }

    fn give(self: *Storage, inputs: *Inputs) void {
        const rows = inputs.len;
        inputs.deinit(self.allocator);
        inputs.* = .empty;
        self.release(rows);
    }
};

pub const Native = struct {
    pub const kind: api.Kind = if (builtin.os.tag == .windows) .wsapoll else .poll;
    storage: *Storage,
    owns_storage: bool,
    ownership: ?api.SharedOwnership,
    head: usize = 0,
    tail: usize = 0,
    len: usize = 1,
    enabled_len: usize = 1,
    inputs: Inputs = .empty,
    records: []usize = &.{},
    fds: []poll.pollfd = &.{},
    wakeup: Wakeup,
    cursor: usize = 0,

    pub fn init(allocator: std.mem.Allocator, capacity: usize) !Native {
        if (capacity == 0) return error.InvalidCapacity;
        const storage = try Storage.create(allocator, capacity - 1);
        errdefer storage.destroy();
        return initWithStorage(storage, true, null);
    }

    pub fn initShared(ownership: api.SharedOwnership) !Native {
        std.debug.assert(ownership.owners.len == ownership.poll_storage.capacity and ownership.incarnation != 0);
        return initWithStorage(ownership.poll_storage, false, ownership);
    }

    fn initWithStorage(storage: *Storage, owns_storage: bool, ownership: ?api.SharedOwnership) !Native {
        try storage.attach();
        errdefer storage.detach();
        return .{ .storage = storage, .owns_storage = owns_storage, .ownership = ownership, .wakeup = try Wakeup.init() };
    }

    pub fn deinit(self: *Native, _: std.mem.Allocator) void {
        self.wakeup.deinit();
        self.invalidate();
        var key = self.head;
        while (key != 0) {
            const row = &self.storage.rows[key - 1];
            key = row.next;
            row.state.?.* = 0;
            row.* = .{};
        }
        self.storage.detach();
        if (self.owns_storage) self.storage.destroy();
        self.* = undefined;
    }

    fn pollFd(fd: socket.socket_t, interest: api.Interest) poll.pollfd {
        var events: poll.Events = 0;
        if (interest.read) events |= poll.POLL.IN;
        if (interest.write) events |= poll.POLL.OUT;
        if (interest.terminal) events |= rdhup | (if (builtin.os.tag == .macos) poll.POLL.HUP else 0);
        return .{ .fd = fd, .events = events, .revents = 0 };
    }

    fn enabled(interest: api.Interest) bool {
        return interest.read or interest.write or interest.terminal;
    }

    fn rowAt(self: *Native, key: usize) !*Row {
        if (key == 0 or key > self.storage.capacity) return error.InvalidEventRegistration;
        if (self.ownership) |shared| if (!shared.contains(key - 1)) return error.InvalidEventRegistration;
        return &self.storage.rows[key - 1];
    }

    fn invalidate(self: *Native) void {
        if (self.inputs.len == 0) return;
        self.storage.give(&self.inputs);
        self.records = &.{};
        self.fds = &.{};
    }

    fn swapRows(self: *Native, a: usize, b: usize) void {
        if (a == b) return;
        std.debug.assert(a != 0 and b != 0);
        std.mem.swap(usize, &self.records[a], &self.records[b]);
        std.mem.swap(poll.pollfd, &self.fds[a], &self.fds[b]);
        const first = &self.storage.rows[self.records[a] - 1];
        const second = &self.storage.rows[self.records[b] - 1];
        first.position = a;
        second.position = b;
        first.state.?.* = a + 1;
        second.state.?.* = b + 1;
    }

    /// Snapshot positions may change; the caller state address remains stable until removal.
    pub fn update(self: *Native, fd: socket.socket_t, key: usize, interest: api.Interest, state: *usize) !void {
        const row = try self.rowAt(key);
        if (fd == poll.INVALID_FD or (builtin.os.tag != .windows and fd < 0)) return error.InvalidSocket;
        if (state.* == 0) {
            if (row.state != null) return error.InvalidEventRegistration;
            self.invalidate();
            row.* = .{ .fd = fd, .interest = interest, .state = state, .prev = self.tail };
            if (self.tail != 0) self.storage.rows[self.tail - 1].next = key else self.head = key;
            self.tail = key;
            self.len += 1;
            if (enabled(interest)) self.enabled_len += 1;
            state.* = key;
        } else {
            if (row.fd != fd or row.state != state) return error.InvalidEventRegistration;
            const was_enabled = enabled(row.interest);
            const is_enabled = enabled(interest);
            row.interest = interest;
            if (self.inputs.len != 0) {
                const pos = row.position;
                self.fds[pos] = pollFd(fd, interest);
                if (is_enabled and !was_enabled) self.swapRows(pos, self.enabled_len);
                if (!is_enabled and was_enabled) self.swapRows(pos, self.enabled_len - 1);
            }
            if (is_enabled and !was_enabled) self.enabled_len += 1;
            if (!is_enabled and was_enabled) self.enabled_len -= 1;
        }
        if (self.cursor >= self.enabled_len) self.cursor = 0;
    }

    pub fn remove(self: *Native, fd: socket.socket_t, key: usize, state: *usize) !bool {
        const row = try self.rowAt(key);
        if (state.* == 0) return true;
        if (row.fd != fd or row.state != state) return error.InvalidEventRegistration;
        self.invalidate();
        if (row.prev != 0) self.storage.rows[row.prev - 1].next = row.next else self.head = row.next;
        if (row.next != 0) self.storage.rows[row.next - 1].prev = row.prev else self.tail = row.prev;
        if (enabled(row.interest)) self.enabled_len -= 1;
        self.len -= 1;
        row.* = .{};
        state.* = 0;
        if (self.cursor >= self.enabled_len) self.cursor = 0;
        return true;
    }

    /// Prepare before fallback retires the preferred backend; stable membership reuses this allocation.
    pub fn prepareInput(self: *Native) !void {
        if (self.inputs.len != 0 or self.len == 1) return;
        self.inputs = try self.storage.reserve(self.len);
        const columns = self.inputs.slice();
        self.records = columns.items(.key);
        self.fds = columns.items(.input);
        self.records[0] = 0;
        self.fds[0] = pollFd(self.wakeup.recv_sock, .{ .read = true });
        var next_enabled: usize = 1;
        var next_paused = self.enabled_len;
        var key = self.head;
        while (key != 0) {
            const row = &self.storage.rows[key - 1];
            const position = if (enabled(row.interest)) next_enabled else next_paused;
            if (enabled(row.interest)) next_enabled += 1 else next_paused += 1;
            self.records[position] = key;
            self.fds[position] = pollFd(row.fd, row.interest);
            row.position = position;
            row.state.?.* = position + 1;
            key = row.next;
        }
        std.debug.assert(next_enabled == self.enabled_len and next_paused == self.len);
    }

    pub fn wait(self: *Native, output: []api.NativeEvent, timeout_ms: i32) !usize {
        if (output.len == 0) return error.EmptyEventBuffer;
        try self.prepareInput();
        var wake_input = [_]poll.pollfd{pollFd(self.wakeup.recv_sock, .{ .read = true })};
        const fds = if (self.inputs.len == 0) &wake_input else self.fds[0..self.enabled_len];
        const count = poll.poll(fds, timeout_ms) catch |err| {
            if (err == error.Interrupted) return 0;
            return error.EventWaitFailed;
        };
        if (count == 0) return 0;
        var written: usize = 0;
        const start = self.cursor % self.enabled_len;
        for (0..self.enabled_len) |offset| {
            const pos = (start + offset) % self.enabled_len;
            const key = if (self.inputs.len == 0) 0 else self.records[pos];
            const pfd = fds[pos];
            if (pfd.revents == 0) continue;
            if (key == 0) {
                if (poll.hasError(pfd.revents)) return error.EventWakeFailed;
                try self.wakeup.drain();
            }
            output[written] = .{ .key = key, .flags = .{
                .read = pfd.events & poll.POLL.IN != 0 and pfd.revents & poll.POLL.IN != 0,
                .write = pfd.events & poll.POLL.OUT != 0 and pfd.revents & poll.POLL.OUT != 0,
                .terminal = pfd.revents & (poll.POLL.HUP | rdhup) != 0,
                .failed = pfd.revents & (poll.POLL.ERR | poll.POLL.NVAL) != 0,
            } };
            written += 1;
            self.cursor = (pos + 1) % self.enabled_len;
            if (written == output.len) break;
        }
        return written;
    }

    pub fn wake(self: *Native) !void {
        try self.wakeup.wake();
    }
};
