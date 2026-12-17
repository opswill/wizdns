// Verify circuit probe ownership and concurrent reopening admission.

const std = @import("std");
const compat_atomic = @import("wizdns").platform.compat.atomic;
const circuit = @import("wizdns").internals.upstream.resolver.circuit;

test "upstream.resolver.circuit: each probe completion releases only its own slot" {
    for ([_]bool{ false, true }) |failed| {
        var failures = std.atomic.Value(u32).init(0);
        var open_until = compat_atomic.Value(u64).init(100);
        var half_open = std.atomic.Value(u32).init(0);
        var rejected = compat_atomic.Value(u64).init(0);
        var open_total = compat_atomic.Value(u64).init(0);
        var probe_total = compat_atomic.Value(u64).init(0);

        try std.testing.expect(try circuit.tryEnter(&open_until, &half_open, &rejected, 2, 100));
        try std.testing.expect(try circuit.tryEnter(&open_until, &half_open, &rejected, 2, 100));
        if (failed) {
            circuit.noteFailure(&failures, &open_until, &half_open, &open_total, &probe_total, 64, 1000, true);
        } else {
            circuit.noteSuccess(&failures, &open_until, &half_open, &probe_total, true);
        }
        try std.testing.expectEqual(@as(u32, 1), half_open.load(.acquire));
        circuit.rollbackProbe(&half_open, true);
        try std.testing.expectEqual(@as(u32, 0), half_open.load(.acquire));
    }
}

test "upstream.resolver.circuit: a failed probe cannot admit its successor while reopening" {
    const ConcurrentReopen = struct {
        const rounds = 20_000;

        failures: std.atomic.Value(u32) = .init(0),
        open_until: compat_atomic.Value(u64) = .init(100),
        half_open: std.atomic.Value(u32) = .init(1),
        rejected: compat_atomic.Value(u64) = .init(0),
        open_total: compat_atomic.Value(u64) = .init(0),
        probe_total: compat_atomic.Value(u64) = .init(0),
        started: std.atomic.Value(u32) = .init(0),
        finished: std.atomic.Value(u32) = .init(0),

        fn run(self: *@This()) void {
            for (1..rounds + 1) |round| {
                while (self.started.load(.acquire) < round) std.atomic.spinLoopHint();
                circuit.noteFailure(&self.failures, &self.open_until, &self.half_open, &self.open_total, &self.probe_total, 64, 1000, true);
                self.finished.store(@intCast(round), .release);
            }
        }
    };

    var context: ConcurrentReopen = .{};
    const worker = try std.Thread.spawn(.{}, ConcurrentReopen.run, .{&context});
    var admitted: usize = 0;
    for (1..ConcurrentReopen.rounds + 1) |round| {
        context.open_until.store(100, .release);
        context.half_open.store(1, .release);
        context.started.store(@intCast(round), .release);
        if (circuit.tryEnter(&context.open_until, &context.half_open, &context.rejected, 1, 100)) |probe| {
            admitted += 1;
            circuit.rollbackProbe(&context.half_open, probe);
        } else |_| {}
        while (context.finished.load(.acquire) < round) std.atomic.spinLoopHint();
    }
    worker.join();
    try std.testing.expectEqual(@as(usize, 0), admitted);
    try std.testing.expectEqual(@as(u32, 0), context.half_open.load(.acquire));
    try std.testing.expectEqual(@as(u64, ConcurrentReopen.rounds), context.rejected.load(.acquire));
}
