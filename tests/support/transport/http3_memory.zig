// Native HTTP3 allocator ledger counts library releases separately from arena backing.
const std = @import("std");
const h3 = @import("wizdns").platform.bindings.http3;

pub const Memory = struct {
    const Header = struct { size: usize align(16) };
    allocator: std.mem.Allocator,
    calls: usize = 0,
    fail_after: usize = std.math.maxInt(usize),
    live_bytes: usize = 0,

    fn header(ptr: *anyopaque) *Header {
        return @ptrFromInt(@intFromPtr(ptr) - @sizeOf(Header));
    }

    fn allocate(size: usize, user_data: ?*anyopaque) callconv(.c) ?*anyopaque {
        const self: *@This() = @ptrCast(@alignCast(user_data.?));
        const call = self.calls;
        self.calls += 1;
        if (call >= self.fail_after) return null;
        const total = std.math.add(usize, size, @sizeOf(Header)) catch return null;
        const block = self.allocator.alignedAlloc(u8, .of(Header), total) catch return null;
        const prefix: *Header = @ptrCast(block.ptr);
        prefix.* = .{ .size = size };
        self.live_bytes += size;
        return @ptrCast(block.ptr + @sizeOf(Header));
    }

    fn release(ptr: ?*anyopaque, user_data: ?*anyopaque) callconv(.c) void {
        const self: *@This() = @ptrCast(@alignCast(user_data.?));
        if (ptr) |value| self.live_bytes -= header(value).size;
        // The test arena owns backing; live_bytes counts native release calls.
    }

    fn zero(count: usize, size: usize, user_data: ?*anyopaque) callconv(.c) ?*anyopaque {
        const length = std.math.mul(usize, count, size) catch return null;
        const ptr = allocate(length, user_data) orelse return null;
        @memset(@as([*]u8, @ptrCast(ptr))[0..length], 0);
        return ptr;
    }

    fn resize(old: ?*anyopaque, size: usize, user_data: ?*anyopaque) callconv(.c) ?*anyopaque {
        const ptr = allocate(size, user_data) orelse return null;
        if (old) |value| {
            @memcpy(@as([*]u8, @ptrCast(ptr))[0..@min(size, header(value).size)], @as([*]const u8, @ptrCast(value))[0..@min(size, header(value).size)]);
            release(value, user_data);
        }
        return ptr;
    }

    pub fn api(self: *@This()) h3.c.nghttp3_mem {
        return .{ .user_data = self, .malloc = allocate, .calloc = zero, .realloc = resize, .free = release };
    }
};
