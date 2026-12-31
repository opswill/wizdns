// Manual listener allocator forwards production allocation and records owned bytes in the native joint ledger.
const std = @import("std");
extern "c" fn wizdns_memory_add(n: usize) void;
extern "c" fn wizdns_memory_remove(n: usize) void;
pub extern "c" fn wizdns_memory_report() void;
extern "c" fn wizdns_memory_application_live() usize;
extern "c" fn wizdns_regex_calls() usize;
extern "c" fn wizdns_memory_self_check() void;

pub const Accounting = struct {
    inner: std.mem.Allocator,

    pub fn allocator(self: *@This()) std.mem.Allocator {
        return .{ .ptr = self, .vtable = &.{ .alloc = alloc, .resize = resize, .remap = remap, .free = free } };
    }
    fn alloc(raw: *anyopaque, len: usize, alignment: std.mem.Alignment, address: usize) ?[*]u8 {
        const self: *@This() = @ptrCast(@alignCast(raw));
        const result = self.inner.rawAlloc(len, alignment, address) orelse return null;
        wizdns_memory_add(len);
        return result;
    }
    fn resize(raw: *anyopaque, memory: []u8, alignment: std.mem.Alignment, len: usize, address: usize) bool {
        const self: *@This() = @ptrCast(@alignCast(raw));
        if (!self.inner.rawResize(memory, alignment, len, address)) return false;
        resized(memory.len, len);
        return true;
    }
    fn remap(raw: *anyopaque, memory: []u8, alignment: std.mem.Alignment, len: usize, address: usize) ?[*]u8 {
        const self: *@This() = @ptrCast(@alignCast(raw));
        const result = self.inner.rawRemap(memory, alignment, len, address) orelse return null;
        resized(memory.len, len);
        return result;
    }
    fn free(raw: *anyopaque, memory: []u8, alignment: std.mem.Alignment, address: usize) void {
        const self: *@This() = @ptrCast(@alignCast(raw));
        self.inner.rawFree(memory, alignment, address);
        wizdns_memory_remove(memory.len);
    }
    fn resized(old: usize, new: usize) void {
        if (new >= old) wizdns_memory_add(new - old) else wizdns_memory_remove(old - new);
    }
};

pub fn selfCheck() void {
    var buffer: [512]u8 = undefined;
    var fixed = std.heap.FixedBufferAllocator.init(&buffer);
    var accounting: Accounting = .{ .inner = fixed.allocator() };
    const a = accounting.allocator();
    const p = a.rawAlloc(64, .of(u8), @returnAddress()).?;
    std.debug.assert(wizdns_memory_application_live() == 64);
    std.debug.assert(a.rawResize(p[0..64], .of(u8), 128, @returnAddress()));
    std.debug.assert(wizdns_memory_application_live() == 128);
    std.debug.assert(!a.rawResize(p[0..128], .of(u8), 1024, @returnAddress()));
    std.debug.assert(wizdns_memory_application_live() == 128);
    const q = a.rawRemap(p[0..128], .of(u8), 256, @returnAddress()).?;
    std.debug.assert(wizdns_memory_application_live() == 256);
    std.debug.assert(a.rawRemap(q[0..256], .of(u8), 1024, @returnAddress()) == null);
    std.debug.assert(wizdns_memory_application_live() == 256);
    std.debug.assert(a.rawResize(q[0..256], .of(u8), 32, @returnAddress()));
    std.debug.assert(a.rawAlloc(1024, .of(u8), @returnAddress()) == null);
    std.debug.assert(wizdns_memory_application_live() == 32);
    a.rawFree(q[0..32], .of(u8), @returnAddress());
    std.debug.assert(wizdns_memory_application_live() == 0);
    checkRegexBatch() catch unreachable;
    wizdns_memory_self_check();
}

fn checkRegexBatch() !void {
    const Predicates = @import("rules/predicates.zig").Predicates;
    const PatternSet = @import("rules/predicates.zig").PatternSet;
    const patterns = [_][]const u8{ "^one$", "^two$", "^three$", "^last$" };
    var index = @import("rules/request_index.zig").RequestIndex{ .allocator = std.heap.page_allocator };
    defer index.deinit();
    var store = try Predicates.build(std.heap.page_allocator, &.{.{
        .name = "batch",
        .request = &.{.{ .match = .{ .qname = .{ .regex = &patterns } }, .actions = &.{} }},
    }}, null, &index);
    defer store.deinit();

    var scratch: @import("rules/predicates.zig").Scratch = .{};
    defer scratch.deinit();
    const codes = store.domain.owned_batches.items[0];
    const before = wizdns_regex_calls();
    std.debug.assert(!try PatternSet.matchCodes(&.{}, "last", &scratch));
    std.debug.assert(!try PatternSet.matchCodes(codes, "absent", &scratch));
    std.debug.assert(wizdns_regex_calls() == before);
    std.debug.assert(try PatternSet.matchCodes(codes, "one", &scratch));
    const first = wizdns_regex_calls();
    std.debug.assert(first > before);
    std.debug.assert(try PatternSet.matchCodes(codes, "last", &scratch));
    std.debug.assert(wizdns_regex_calls() == first);
}
