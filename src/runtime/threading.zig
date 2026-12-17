// runtime/threading.zig - production thread spawn defaults

const std = @import("std");

const PRODUCTION_STACK_BYTES: usize = 1024 * 1024;

pub fn spawn(comptime function: anytype, args: anytype) std.Thread.SpawnError!std.Thread {
    return std.Thread.spawn(.{ .stack_size = PRODUCTION_STACK_BYTES }, function, args);
}

pub fn spawnWithStackSize(stack_size: usize, comptime function: anytype, args: anytype) std.Thread.SpawnError!std.Thread {
    return std.Thread.spawn(.{ .stack_size = stack_size }, function, args);
}
