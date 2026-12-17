// Shared server storage for stable framed DNS, HTTP and QUIC requests through delivery and transport retirement.
const std = @import("std");
const h1 = @import("doh/h1/request_context.zig");
const h2 = @import("doh/h2/stream.zig");
const h3 = @import("doh/h3/stream.zig");
const doq = @import("doq/stream.zig");
const framed = @import("dns_stream/framed_dns.zig");
const quic_memory = @import("../../runtime/native_memory.zig");
const reuse = @import("reuse_limits.zig");

pub const Kind = enum { doh1, doh2, doh3, doq, dns_stream };

fn Value(comptime kind: Kind) type {
    return switch (kind) {
        .dns_stream => framed.RequestContext,
        .doh1 => h1.RequestContext,
        .doh2 => h2.StreamContext,
        .doh3 => h3.StreamContext,
        .doq => doq.StreamContext,
    };
}

fn Box(comptime kind: Kind) type {
    return struct { value: Value(kind), slot: *Slot };
}

const Payload = union(enum) {
    empty,
    dns_stream: Box(.dns_stream),
    doh1: Box(.doh1),
    doh2: Box(.doh2),
    doh3: Box(.doh3),
    doq: Box(.doq),
};
const Slot = struct { payload: Payload = .empty, next: ?*Slot, leased: bool = false };

pub const Storage = struct {
    const Key = struct { owner: *anyopaque, id: i64 };

    allocator: std.mem.Allocator,
    quic_memory: quic_memory.Memory,
    slots: []Slot,
    free: ?*Slot,
    used: usize = 0,
    mutex: std.Io.Mutex = .init,
    index: std.array_hash_map.Auto(Key, *anyopaque) = .empty,

    pub fn create(allocator: std.mem.Allocator, capacity: usize) !*Storage {
        const native_bytes = try @import("../../transport/quic/runtime.zig").nativeMemoryBytes(capacity);
        const self = try allocator.create(Storage);
        errdefer allocator.destroy(self);
        const slots = try allocator.alloc(Slot, capacity);
        errdefer allocator.free(slots);
        var index: std.array_hash_map.Auto(Key, *anyopaque) = .empty;
        errdefer index.deinit(allocator);
        try index.ensureTotalCapacity(allocator, capacity);
        for (slots, 0..) |*slot, i| slot.* = .{ .next = if (i + 1 < capacity) &slots[i + 1] else null };
        self.* = .{ .allocator = allocator, .slots = slots, .free = &slots[0], .index = index, .quic_memory = undefined };
        self.quic_memory.init(allocator, native_bytes);
        return self;
    }

    /// All owners have stopped and returned their protocol objects.
    pub fn destroy(self: *Storage) void {
        self.quic_memory.deinit();
        std.debug.assert(self.used == 0);
        std.debug.assert(self.index.count() == 0);
        for (self.slots) |*slot| self.clear(slot);
        const allocator = self.allocator;
        self.index.deinit(allocator);
        allocator.free(self.slots);
        allocator.destroy(self);
    }

    pub fn bindObject(self: *Storage, owner: *anyopaque, id: i64, value: *anyopaque) void {
        self.mutex.lockUncancelable(std.Options.debug_io);
        defer self.mutex.unlock(std.Options.debug_io);
        const key: Key = .{ .owner = owner, .id = id };
        std.debug.assert(!self.index.contains(key) and self.index.count() < self.slots.len);
        self.index.putAssumeCapacityNoClobber(key, value);
    }

    pub fn getObject(self: *Storage, comptime kind: Kind, owner: *anyopaque, id: i64) ?*Value(kind) {
        self.mutex.lockUncancelable(std.Options.debug_io);
        defer self.mutex.unlock(std.Options.debug_io);
        return @ptrCast(@alignCast(self.index.get(.{ .owner = owner, .id = id }) orelse return null));
    }

    pub fn unbindObject(self: *Storage, owner: *anyopaque, id: i64) void {
        self.mutex.lockUncancelable(std.Options.debug_io);
        defer self.mutex.unlock(std.Options.debug_io);
        _ = self.index.swapRemove(.{ .owner = owner, .id = id });
    }

    pub fn acquire(self: *Storage, comptime kind: Kind) !*Value(kind) {
        self.mutex.lockUncancelable(std.Options.debug_io);
        const slot = self.free orelse {
            self.mutex.unlock(std.Options.debug_io);
            return error.UpstreamBusy;
        };
        self.free = slot.next;
        slot.leased = true;
        self.used += 1;
        self.mutex.unlock(std.Options.debug_io);
        // The detached slot belongs to this owner; allocation and buffer cleanup never hold the pool lock.
        if (std.meta.activeTag(slot.payload) != @field(std.meta.Tag(Payload), @tagName(kind))) {
            self.clear(slot);
            const value: Value(kind) = switch (kind) {
                .doh1, .doh2, .dns_stream => .{},
                .doh3 => .{ .allocator = self.allocator, .response_data = .empty, .request_data = &.{}, .request_ctx = .{ .authority = "", .path = "" } },
                .doq => .{ .allocator = self.allocator, .response_data = .empty, .request_data = &.{} },
            };
            slot.payload = @unionInit(Payload, @tagName(kind), .{ .value = value, .slot = slot });
        }
        return &@field(slot.payload, @tagName(kind)).value;
    }

    pub fn release(self: *Storage, comptime kind: Kind, value: *Value(kind)) void {
        std.debug.assert(value.pending_link.prev == null and value.pending_link.next == null);
        if (kind != .dns_stream) std.debug.assert(value.ready_next == null);
        if (kind == .doq) std.debug.assert(!value.write_pending and value.write_link.prev == null and value.write_link.next == null and value.send_next == null);
        if (kind == .doh2 or kind == .doh3 or kind == .doq) std.debug.assert(!value.active and value.active_link.prev == null and value.active_link.next == null and !value.deadline_link.queued and !value.change_queued);
        const box: *Box(kind) = @fieldParentPtr("value", value);
        switch (kind) {
            .dns_stream => {
                std.debug.assert(!value.deadline_link.queued);
                value.clearForReuse(self.allocator, reuse.REQUEST_BUFFER_RETAIN_BYTES);
            },
            .doh1 => value.clearForReuse(self.allocator),
            .doh2 => {
                h2.clearOrFreeBuffer(&value.response_data, self.allocator, reuse.RESPONSE_BUFFER_RETAIN_BYTES);
                h2.shrinkRequestBuffer(value, self.allocator, reuse.REQUEST_BUFFER_RETAIN_BYTES);
                value.* = .{ .response_data = value.response_data, .request_data = value.request_data };
            },
            .doh3 => {
                value.resetForPool();
                value.request_ctx = .{ .authority = "", .path = "" };
            },
            .doq => {
                doq.clearOrShrinkResponseBuffer(self.allocator, &value.response_data, reuse.RESPONSE_BUFFER_RETAIN_BYTES);
                doq.shrinkRequestBuffer(self.allocator, value, reuse.REQUEST_BUFFER_RETAIN_BYTES);
                value.* = .{ .allocator = self.allocator, .response_data = value.response_data, .request_data = value.request_data };
            },
        }
        self.put(box.slot);
    }

    /// Reset and shutdown discard in-flight buffers after the protocol library ends its borrow.
    pub fn discard(self: *Storage, comptime kind: Kind, value: *Value(kind)) void {
        std.debug.assert(value.pending_link.prev == null and value.pending_link.next == null);
        if (kind != .dns_stream) std.debug.assert(value.ready_next == null);
        if (kind == .doq) std.debug.assert(!value.write_pending and value.write_link.prev == null and value.write_link.next == null and value.send_next == null);
        if (kind == .doh2 or kind == .doh3 or kind == .doq) std.debug.assert(!value.active and value.active_link.prev == null and value.active_link.next == null and !value.deadline_link.queued and !value.change_queued);
        const box: *Box(kind) = @fieldParentPtr("value", value);
        const slot = box.slot;
        self.clear(slot);
        self.put(slot);
    }

    fn put(self: *Storage, slot: *Slot) void {
        self.mutex.lockUncancelable(std.Options.debug_io);
        defer self.mutex.unlock(std.Options.debug_io);
        std.debug.assert(slot.leased);
        slot.leased = false;
        self.used -= 1;
        slot.next = self.free;
        self.free = slot;
    }

    fn clear(self: *Storage, slot: *Slot) void {
        switch (slot.payload) {
            .empty => {},
            .dns_stream => |*box| box.value.deinit(self.allocator),
            .doh1 => |*box| box.value.deinit(self.allocator),
            .doh2 => |*box| box.value.deinit(self.allocator),
            .doh3 => |*box| box.value.deinit(),
            .doq => |*box| box.value.deinit(),
        }
        slot.payload = .empty;
    }
};
