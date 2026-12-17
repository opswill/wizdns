// Manual bridge drives native control pressure through the production QUIC allocator.
const std = @import("std");
const wizdns = @import("wizdns");
const Memory = wizdns.internals.runtime.native_memory.Memory;
const c = wizdns.platform.bindings.quic.c;

extern fn wizdns_quic_memory_pressure(*const c.ngtcp2_mem, *const fn (?*anyopaque) callconv(.c) usize, *const fn (?*anyopaque, usize) callconv(.c) void, usize) void;

const State = struct {
    backing: std.testing.FailingAllocator,
    memory: Memory,
    frozen: bool = false,
    frozen_rejections: u64 = 0,
};

fn used(ctx: ?*anyopaque) callconv(.c) usize {
    const memory: *Memory = @ptrCast(@alignCast(ctx.?));
    return memory.used_bytes.load(.monotonic);
}

fn setLimit(ctx: ?*anyopaque, limit: usize) callconv(.c) void {
    const memory: *Memory = @ptrCast(@alignCast(ctx.?));
    const state: *State = @fieldParentPtr("memory", memory);
    if (state.frozen) {
        std.debug.assert(!state.backing.has_induced_failure);
        std.debug.assert(memory.rejected.load(.monotonic) == state.frozen_rejections);
        state.backing.fail_index = std.math.maxInt(usize);
        state.backing.resize_fail_index = std.math.maxInt(usize);
    } else {
        state.backing.fail_index = state.backing.alloc_index;
        state.backing.resize_fail_index = state.backing.resize_index;
        state.backing.has_induced_failure = false;
        state.frozen_rejections = memory.rejected.load(.monotonic);
    }
    state.frozen = !state.frozen;
    memory.limit_bytes = limit;
}

test "QUIC native byte pressure sends close without allocation and restores the shared pool" {
    var state: State = .{ .backing = .init(std.testing.allocator, .{}), .memory = undefined };
    state.memory.init(state.backing.allocator(), 64 * 1024);
    defer state.memory.deinit();
    wizdns_quic_memory_pressure(&state.memory.api, used, setLimit, state.memory.limit_bytes);
    try std.testing.expectEqual(@as(usize, 0), state.memory.used_bytes.load(.monotonic));
    try std.testing.expect(!state.frozen);
    try std.testing.expect(state.memory.rejected.load(.monotonic) > 0);
}
