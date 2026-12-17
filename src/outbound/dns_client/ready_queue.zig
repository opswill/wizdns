// Owner-local completion stack embedded in stable protocol objects.
pub fn Queue(comptime Context: type) type {
    return struct {
        const Self = @This();
        head: ?*Context = null,
        len: usize = 0,

        pub fn push(self: *Self, value: *Context) void {
            value.ready_next = self.head;
            self.head = value;
            self.len += 1;
        }

        pub fn pop(self: *Self) ?*Context {
            const value = self.head orelse return null;
            self.head = value.ready_next;
            value.ready_next = null;
            self.len -= 1;
            return value;
        }
    };
}
