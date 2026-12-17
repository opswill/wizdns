// Shared QUIC native allocations hold a byte lease through native destruction.
const std = @import("std");
const compat_atomic = @import("../platform/mod.zig").compat.atomic;
const c = @import("../platform/mod.zig").bindings.quic.c;
const http3 = @import("../platform/mod.zig").bindings.http3.c;

pub const Memory = struct {
    const Header = struct { length: usize align(@alignOf(c.max_align_t)) };

    allocator: std.mem.Allocator,
    limit_bytes: usize,
    used_bytes: std.atomic.Value(usize) align(std.atomic.cache_line),
    rejected: compat_atomic.Value(u64),
    api: c.ngtcp2_mem align(std.atomic.cache_line),
    http3_api: http3.nghttp3_mem,

    /// Initialize in final storage: protocol libraries borrow these tables and their context.
    pub fn init(self: *Memory, allocator: std.mem.Allocator, limit_bytes: usize) void {
        self.* = .{
            .allocator = allocator,
            .limit_bytes = limit_bytes,
            .used_bytes = .init(0),
            .rejected = .init(0),
            .api = .{ .user_data = self, .malloc = allocate, .free = release, .calloc = zero, .realloc = resize },
            .http3_api = .{ .user_data = self, .malloc = allocate, .free = release, .calloc = zero, .realloc = resize },
        };
    }

    pub fn deinit(self: *Memory) void {
        std.debug.assert(self.used_bytes.load(.monotonic) == 0);
    }

    fn acquire(self: *Memory, size: usize) bool {
        var used = self.used_bytes.load(.monotonic);
        while (true) {
            if (size > self.limit_bytes - used) {
                _ = self.rejected.fetchAdd(1, .monotonic);
                return false;
            }
            used = self.used_bytes.cmpxchgWeak(used, used + size, .monotonic, .monotonic) orelse return true;
        }
    }

    fn giveBack(self: *Memory, size: usize) void {
        const old = self.used_bytes.fetchSub(size, .monotonic);
        std.debug.assert(old >= size);
    }

    fn prefix(ptr: *anyopaque) *Header {
        return @ptrFromInt(@intFromPtr(ptr) - @sizeOf(Header));
    }

    fn allocate(size: usize, user_data: ?*anyopaque) callconv(.c) ?*anyopaque {
        const self: *Memory = @ptrCast(@alignCast(user_data.?));
        const length = std.math.add(usize, size, @sizeOf(Header)) catch return null;
        if (!self.acquire(length)) return null;
        const block = self.allocator.alignedAlloc(u8, .of(Header), length) catch {
            self.giveBack(length);
            return null;
        };
        const header: *Header = @ptrCast(block.ptr);
        header.* = .{ .length = length };
        return block.ptr + @sizeOf(Header);
    }

    fn release(ptr: ?*anyopaque, user_data: ?*anyopaque) callconv(.c) void {
        const value = ptr orelse return;
        const self: *Memory = @ptrCast(@alignCast(user_data.?));
        const header = prefix(value);
        const length = header.length;
        self.allocator.free(@as([*]align(@alignOf(Header)) u8, @ptrCast(header))[0..length]);
        self.giveBack(length);
    }

    fn zero(count: usize, size: usize, user_data: ?*anyopaque) callconv(.c) ?*anyopaque {
        const length = std.math.mul(usize, count, size) catch return null;
        const ptr = allocate(length, user_data) orelse return null;
        @memset(@as([*]u8, @ptrCast(ptr))[0..length], 0);
        return ptr;
    }

    fn resize(old: ?*anyopaque, size: usize, user_data: ?*anyopaque) callconv(.c) ?*anyopaque {
        const value = old orelse return allocate(size, user_data);
        if (size == 0) {
            release(value, user_data);
            return null;
        }
        const self: *Memory = @ptrCast(@alignCast(user_data.?));
        const header = prefix(value);
        const before = header.length;
        const after = std.math.add(usize, size, @sizeOf(Header)) catch return null;
        if (after == before) return value;
        const growth = after -| before;
        if (!self.acquire(growth)) return null;
        const block = @as([*]u8, @ptrCast(header))[0..before];
        if (self.allocator.rawResize(block, .of(Header), after, @returnAddress())) {
            header.length = after;
            if (before > after) self.giveBack(before - after);
            return value;
        }
        self.giveBack(growth);
        // A moving resize holds both allocations until the copy has finished.
        const replacement = allocate(size, user_data) orelse return null;
        const copy_length = @min(before - @sizeOf(Header), size);
        @memcpy(@as([*]u8, @ptrCast(replacement))[0..copy_length], @as([*]const u8, @ptrCast(value))[0..copy_length]);
        release(value, user_data);
        return replacement;
    }
};
