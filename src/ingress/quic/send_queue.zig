// Bounded QUIC snapshots retire on successful socket send or after their owner consumes a send failure.
const std = @import("std");
const platform = @import("../../platform/mod.zig");
const quic = @import("../../transport/quic/runtime.zig");
const Lease = @import("connection_routes.zig").Lease;
const Loop = @import("../../runtime/owner_loop.zig").OwnerLoop(platform.compat.events.Backend, void);
const List = @import("../../runtime/intrusive_list.zig").List;
const Link = @import("../../runtime/intrusive_list.zig").Link;
const socket = platform.compat.socket;

pub const Queue = struct {
    const Self = @This();
    const none = std.math.maxInt(u32);
    pub const Packet = struct {
        link: Link(@This()) = .{},
        next_free: u32 = none,
        route: Lease = undefined,
        remote: socket.sockaddr_storage = undefined,
        remote_len: socket.socklen_t = 0,
        len: usize = 0,
        bytes: [platform.bindings.quic.MAX_PKTLEN_IPV4]u8 = undefined,
        failure: anyerror = undefined,
    };
    pub const Endpoint = struct {
        queue: *Self,
        id: u32,
        waker: ?*Loop = null,
        inflight: usize = 0,
        stopping: bool = false,
        blocked: bool = false,
        blocked_link: Link(@This()) = .{},
        failures: List(Packet, "link") = .{},

        pub fn send(self: *Endpoint, route: Lease, remote: *const socket.sockaddr_storage, remote_len: socket.socklen_t, bytes: []const u8) !bool {
            if (route.owner != self.id) return error.InvalidOwner;
            if (bytes.len == 0 or bytes.len > @sizeOf(@FieldType(Packet, "bytes"))) return error.InvalidPacketSize;
            if (remote_len == 0 or remote_len > @sizeOf(socket.sockaddr_storage)) return error.InvalidAddress;
            const queue = self.queue;
            queue.mutex.lockUncancelable(std.Options.debug_io);
            if (queue.stopping or self.stopping) {
                queue.mutex.unlock(std.Options.debug_io);
                return error.Stopping;
            }
            const id = queue.free;
            if (id == none) {
                if (!self.blocked) {
                    self.blocked = true;
                    queue.blocked.push(self);
                }
                queue.mutex.unlock(std.Options.debug_io);
                return false;
            }
            const packet = &queue.packets[id];
            queue.free = packet.next_free;
            queue.used += 1;
            self.inflight += 1;
            queue.mutex.unlock(std.Options.debug_io);
            // The producer owns this detached slot; copy outside the shared lock.
            packet.* = .{ .route = route, .remote = remote.*, .remote_len = remote_len, .len = bytes.len };
            @memcpy(packet.bytes[0..bytes.len], bytes);
            queue.mutex.lockUncancelable(std.Options.debug_io);
            const notify = queue.pending.len == 0;
            queue.pending.push(packet);
            queue.mutex.unlock(std.Options.debug_io);
            if (notify) if (queue.waker) |waker| waker.wake() catch platform.compat.process.terminateFailure();
            return true;
        }

        /// The owner has stopped generating packets; the final socket delivery must wake its drain.
        pub fn requestStop(self: *Endpoint) void {
            self.queue.mutex.lockUncancelable(std.Options.debug_io);
            defer self.queue.mutex.unlock(std.Options.debug_io);
            self.stopping = true;
            if (self.blocked) {
                self.queue.blocked.remove(self);
                self.blocked = false;
            }
        }

        pub fn hasFailures(self: *Endpoint) bool {
            self.queue.mutex.lockUncancelable(std.Options.debug_io);
            defer self.queue.mutex.unlock(std.Options.debug_io);
            return self.failures.len != 0;
        }

        pub fn hasOutstanding(self: *Endpoint) bool {
            self.queue.mutex.lockUncancelable(std.Options.debug_io);
            defer self.queue.mutex.unlock(std.Options.debug_io);
            return self.inflight != 0;
        }

        pub fn takeFailure(self: *Endpoint) ?*Packet {
            self.queue.mutex.lockUncancelable(std.Options.debug_io);
            defer self.queue.mutex.unlock(std.Options.debug_io);
            return self.failures.pop();
        }

        /// The owner has consumed the send failure; the snapshot can now be reused.
        pub fn release(self: *Endpoint, packet: *Packet) void {
            const queue = self.queue;
            queue.mutex.lockUncancelable(std.Options.debug_io);
            defer queue.mutex.unlock(std.Options.debug_io);
            std.debug.assert(packet.route.owner == self.id and packet.link.prev == null and packet.link.next == null);
            queue.releaseLocked(packet);
        }
    };

    allocator: std.mem.Allocator,
    packets: []Packet,
    endpoints: []Endpoint,
    free: u32 = 0,
    used: usize = 0,
    pending: List(Packet, "link") = .{},
    sending: ?*Packet = null,
    blocked: List(Endpoint, "blocked_link") = .{},
    stopping: bool = false,
    waker: ?*Loop = null,
    mutex: std.Io.Mutex = .init,

    pub fn create(allocator: std.mem.Allocator, capacity: usize, owner_count: usize) !*Self {
        if (capacity == 0 or owner_count == 0) return error.InvalidCapacity;
        _ = std.math.cast(u32, capacity) orelse return error.CapacityExceeded;
        _ = std.math.cast(u32, owner_count) orelse return error.CapacityExceeded;
        const queue = try allocator.create(Self);
        errdefer allocator.destroy(queue);
        const packets = try allocator.alloc(Packet, capacity);
        errdefer allocator.free(packets);
        const endpoints = try allocator.alloc(Endpoint, owner_count);
        errdefer allocator.free(endpoints);
        queue.* = .{ .allocator = allocator, .packets = packets, .endpoints = endpoints };
        for (packets, 0..) |*packet, id| packet.* = .{ .next_free = if (id + 1 < packets.len) @intCast(id + 1) else none };
        for (endpoints, 0..) |*endpoint, id| endpoint.* = .{ .queue = queue, .id = @intCast(id) };
        return queue;
    }

    pub fn destroy(self: *Self) void {
        std.debug.assert(self.used == 0 and self.sending == null and self.pending.len == 0 and self.blocked.len == 0);
        const allocator = self.allocator;
        allocator.free(self.endpoints);
        allocator.free(self.packets);
        allocator.destroy(self);
    }

    fn releaseLocked(self: *Self, packet: *Packet) void {
        const id: u32 = @intCast((@intFromPtr(packet) - @intFromPtr(self.packets.ptr)) / @sizeOf(Packet));
        packet.next_free = self.free;
        self.free = id;
        self.used -= 1;
        self.endpoints[packet.route.owner].inflight -= 1;
        while (self.blocked.pop()) |endpoint| {
            endpoint.blocked = false;
            if (endpoint.waker) |waker| waker.wake() catch platform.compat.process.terminateFailure();
        }
    }

    /// Only the socket owner borrows and advances the current snapshot.
    pub fn next(self: *Self) ?*Packet {
        if (self.sending) |packet| return packet;
        self.mutex.lockUncancelable(std.Options.debug_io);
        defer self.mutex.unlock(std.Options.debug_io);
        self.sending = self.pending.pop();
        return self.sending;
    }

    pub fn finish(self: *Self, failure: ?anyerror) void {
        const packet = self.sending.?;
        self.sending = null;
        const endpoint = &self.endpoints[packet.route.owner];
        self.mutex.lockUncancelable(std.Options.debug_io);
        if (failure) |err| {
            packet.failure = err;
            endpoint.failures.push(packet);
        } else self.releaseLocked(packet);
        const notify = failure != null or (endpoint.stopping and endpoint.inflight == 0);
        self.mutex.unlock(std.Options.debug_io);
        if (notify) if (endpoint.waker) |waker| waker.wake() catch platform.compat.process.terminateFailure();
    }

    pub fn hasPending(self: *Self) bool {
        if (self.sending != null) return true;
        self.mutex.lockUncancelable(std.Options.debug_io);
        defer self.mutex.unlock(std.Options.debug_io);
        return self.pending.len != 0;
    }

    /// Stop publishers first; the socket owner still consumes all published snapshots.
    pub fn requestStop(self: *Self) void {
        self.mutex.lockUncancelable(std.Options.debug_io);
        defer self.mutex.unlock(std.Options.debug_io);
        self.stopping = true;
    }

    /// True means the batch yielded with local output remaining; WouldBlock waits for socket readiness.
    pub fn flush(self: *Self, sock: socket.socket_t) bool {
        var remaining: usize = quic.SEND_PACKET_BUDGET;
        while (remaining != 0) : (remaining -= 1) {
            const packet = self.next() orelse return false;
            const sent = platform.compat.net.sendmsgTo(sock, packet.bytes[0..packet.len], 0, @ptrCast(&packet.remote), packet.remote_len) catch |err| switch (err) {
                error.Interrupted => continue,
                error.WouldBlock => return false,
                else => {
                    self.finish(err);
                    continue;
                },
            };
            self.finish(if (sent == packet.len) null else error.ShortWrite);
        }
        return self.hasPending();
    }

    pub fn usedCount(self: *Self) usize {
        self.mutex.lockUncancelable(std.Options.debug_io);
        defer self.mutex.unlock(std.Options.debug_io);
        return self.used;
    }
};
