// Typed owner-local intrusive lists reuse stable records without separate backing storage.
const std = @import("std");

pub fn Link(comptime Context: type) type {
    return struct { prev: ?*Context = null, next: ?*Context = null };
}

pub fn List(comptime Context: type, comptime field: []const u8) type {
    return struct {
        const Self = @This();
        head: ?*Context = null,
        tail: ?*Context = null,
        len: usize = 0,

        pub fn push(self: *Self, value: *Context) void {
            const link = &@field(value, field);
            link.prev = self.tail;
            link.next = null;
            if (self.tail) |tail| @field(tail, field).next = value else self.head = value;
            self.tail = value;
            self.len += 1;
        }

        pub fn remove(self: *Self, value: *Context) void {
            const link = &@field(value, field);
            std.debug.assert(link.prev != null or self.head == value);
            if (link.prev) |prev| @field(prev, field).next = link.next else self.head = link.next;
            if (link.next) |next| @field(next, field).prev = link.prev else self.tail = link.prev;
            link.* = .{};
            self.len -= 1;
        }

        pub fn pop(self: *Self) ?*Context {
            const value = self.head orelse return null;
            self.remove(value);
            return value;
        }
    };
}
