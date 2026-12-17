// Admission close and retained publisher references share one atomic state.
const std = @import("std");
const Gate = @import("wizdns").runtime.lifetime_gate.LifetimeGate;

test "lifetime gate: reopening preserves retained users and repeated close is idempotent" {
    var gate: Gate = .{};
    try std.testing.expect(try gate.acquire());
    try std.testing.expectEqual(@as(usize, 1), gate.close());
    try std.testing.expectEqual(@as(usize, 1), gate.close());
    try std.testing.expect(!try gate.acquire());
    gate.reopen();
    try std.testing.expectEqual(@as(usize, 1), gate.users());
    try std.testing.expect(try gate.acquire());
    gate.release();
    gate.release();
    try std.testing.expectEqual(@as(usize, 0), gate.close());
    try std.testing.expect(gate.isClosed());
}

test "lifetime gate: close retains an active publisher until its final release" {
    const Publisher = struct {
        gate: *Gate,
        entered: std.Io.Event = .unset,
        leave: std.Io.Event = .unset,
        fn run(self: *@This()) void {
            std.debug.assert(self.gate.acquire() catch unreachable);
            self.entered.set(std.testing.io);
            self.leave.waitUncancelable(std.testing.io);
            self.gate.release();
        }
    };
    var gate: Gate = .{};
    for (0..32) |_| {
        var publisher: Publisher = .{ .gate = &gate };
        {
            const thread = try std.Thread.spawn(.{}, Publisher.run, .{&publisher});
            defer {
                publisher.leave.set(std.testing.io);
                thread.join();
            }
            try publisher.entered.waitTimeout(std.testing.io, .{ .duration = .{ .raw = .fromSeconds(1), .clock = .awake } });
            try std.testing.expectEqual(@as(usize, 1), gate.close());
            try std.testing.expect(!try gate.acquire());
        }
        try std.testing.expectEqual(@as(usize, 0), gate.close());
        gate.reopen();
    }
}

test "lifetime gate: acquisition racing close is either counted or rejected" {
    const Publisher = struct {
        gate: *Gate,
        start: std.Io.Event = .unset,
        done: std.Io.Event = .unset,
        leave: std.Io.Event = .unset,
        acquired: bool = false,
        fn run(self: *@This()) void {
            self.start.waitUncancelable(std.testing.io);
            self.acquired = self.gate.acquire() catch unreachable;
            self.done.set(std.testing.io);
            self.leave.waitUncancelable(std.testing.io);
            if (self.acquired) self.gate.release();
        }
    };
    for (0..64) |_| {
        var gate: Gate = .{};
        var publisher: Publisher = .{ .gate = &gate };
        const thread = try std.Thread.spawn(.{}, Publisher.run, .{&publisher});
        defer {
            publisher.start.set(std.testing.io);
            publisher.leave.set(std.testing.io);
            thread.join();
        }
        publisher.start.set(std.testing.io);
        const retained = gate.close();
        try publisher.done.waitTimeout(std.testing.io, .{ .duration = .{ .raw = .fromSeconds(1), .clock = .awake } });
        try std.testing.expectEqual(@as(usize, @intFromBool(publisher.acquired)), retained);
        try std.testing.expectEqual(retained, gate.users());
        try std.testing.expect(!try gate.acquire());
    }
}

test "lifetime gate: admitted publisher can retain completion after close without reopening" {
    var gate: Gate = .{};
    try std.testing.expectError(error.NoLifetimeReference, gate.retain());
    try std.testing.expect(try gate.acquire());
    try std.testing.expectEqual(@as(usize, 1), gate.close());
    try gate.retain();
    try std.testing.expectEqual(@as(usize, 2), gate.users());
    try std.testing.expect(!try gate.acquire());
    gate.release();
    try std.testing.expectEqual(@as(usize, 1), gate.users());
    try std.testing.expect(gate.isClosed());
    gate.release();
    try std.testing.expectEqual(@as(usize, 0), gate.users());
    try std.testing.expectError(error.NoLifetimeReference, gate.retain());
}
