// Portable atomic value wrapper supporting 64-bit atomics on 32-bit targets.
const std = @import("std");

const stripe_count = 64;
var stripes: [stripe_count]std.atomic.Value(u32) = @splat(.init(0));

fn lockStripe(addr: usize) *std.atomic.Value(u32) {
    const lock = &stripes[(addr >> 4) & (stripe_count - 1)];
    while (lock.cmpxchgWeak(0, 1, .acquire, .monotonic) != null) {
        while (lock.load(.monotonic) != 0) {
            std.atomic.spinLoopHint();
        }
    }
    return lock;
}

/// Returns native `std.atomic.Value(T)` when `T` fits within target pointer width,
/// or a striped-spinlock-backed 64-bit atomic with the same API on 32-bit targets.
pub fn Value(comptime T: type) type {
    if (@bitSizeOf(T) <= @bitSizeOf(usize)) return std.atomic.Value(T);

    return struct {
        const Self = @This();

        raw: T,

        pub fn init(value: T) Self {
            return .{ .raw = value };
        }

        pub inline fn load(self: *const Self, comptime _: std.builtin.AtomicOrder) T {
            const lock = lockStripe(@intFromPtr(self));
            defer lock.store(0, .release);
            return self.raw;
        }

        pub inline fn store(self: *Self, value: T, comptime _: std.builtin.AtomicOrder) void {
            const lock = lockStripe(@intFromPtr(self));
            defer lock.store(0, .release);
            self.raw = value;
        }

        pub inline fn swap(self: *Self, operand: T, comptime _: std.builtin.AtomicOrder) T {
            const lock = lockStripe(@intFromPtr(self));
            defer lock.store(0, .release);
            const prev = self.raw;
            self.raw = operand;
            return prev;
        }

        pub inline fn cmpxchgStrong(
            self: *Self,
            expected_value: T,
            new_value: T,
            comptime _: std.builtin.AtomicOrder,
            comptime _: std.builtin.AtomicOrder,
        ) ?T {
            const lock = lockStripe(@intFromPtr(self));
            defer lock.store(0, .release);
            const prev = self.raw;
            if (prev == expected_value) {
                self.raw = new_value;
                return null;
            }
            return prev;
        }

        pub inline fn cmpxchgWeak(
            self: *Self,
            expected_value: T,
            new_value: T,
            comptime success_order: std.builtin.AtomicOrder,
            comptime fail_order: std.builtin.AtomicOrder,
        ) ?T {
            return self.cmpxchgStrong(expected_value, new_value, success_order, fail_order);
        }

        pub inline fn fetchAdd(self: *Self, operand: T, comptime _: std.builtin.AtomicOrder) T {
            const lock = lockStripe(@intFromPtr(self));
            defer lock.store(0, .release);
            const prev = self.raw;
            self.raw = prev +% operand;
            return prev;
        }

        pub inline fn fetchSub(self: *Self, operand: T, comptime _: std.builtin.AtomicOrder) T {
            const lock = lockStripe(@intFromPtr(self));
            defer lock.store(0, .release);
            const prev = self.raw;
            self.raw = prev -% operand;
            return prev;
        }

        pub inline fn fetchMin(self: *Self, operand: T, comptime _: std.builtin.AtomicOrder) T {
            const lock = lockStripe(@intFromPtr(self));
            defer lock.store(0, .release);
            const prev = self.raw;
            if (operand < prev) self.raw = operand;
            return prev;
        }

        pub inline fn fetchMax(self: *Self, operand: T, comptime _: std.builtin.AtomicOrder) T {
            const lock = lockStripe(@intFromPtr(self));
            defer lock.store(0, .release);
            const prev = self.raw;
            if (operand > prev) self.raw = operand;
            return prev;
        }

        pub inline fn rmw(
            self: *Self,
            comptime op: std.builtin.AtomicRmwOp,
            operand: T,
            comptime _: std.builtin.AtomicOrder,
        ) T {
            const lock = lockStripe(@intFromPtr(self));
            defer lock.store(0, .release);
            const prev = self.raw;
            self.raw = switch (op) {
                .Xchg => operand,
                .Add => prev +% operand,
                .Sub => prev -% operand,
                .And => prev & operand,
                .Nand => ~(prev & operand),
                .Or => prev | operand,
                .Xor => prev ^ operand,
                .Max => @max(prev, operand),
                .Min => @min(prev, operand),
            };
            return prev;
        }
    };
}
