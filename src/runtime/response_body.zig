// runtime/response_body.zig - response body ownership state

const std = @import("std");

pub const ResponseBody = union(enum) {
    empty,
    borrowed_static: []const u8,
    owned_allocator: struct {
        allocator: std.mem.Allocator,
        bytes: []u8,
    },

    pub fn borrowed(bytes: []const u8) ResponseBody {
        if (bytes.len == 0) return .empty;
        return .{ .borrowed_static = bytes };
    }

    pub fn allocatorOwned(allocator: std.mem.Allocator, bytes: []u8) ResponseBody {
        if (bytes.len == 0) {
            allocator.free(bytes);
            return .empty;
        }
        return .{ .owned_allocator = .{ .allocator = allocator, .bytes = bytes } };
    }

    pub fn slice(self: *const ResponseBody) []const u8 {
        return switch (self.*) {
            .empty => &[_]u8{},
            .borrowed_static => |bytes| bytes,
            .owned_allocator => |owned| owned.bytes,
        };
    }

    pub fn deinit(self: *ResponseBody) void {
        switch (self.*) {
            .empty, .borrowed_static => {},
            .owned_allocator => |owned| owned.allocator.free(owned.bytes),
        }
        self.* = .empty;
    }

    pub fn moveFrom(src: *ResponseBody) ResponseBody {
        const moved = src.*;
        src.* = .empty;
        return moved;
    }
};
