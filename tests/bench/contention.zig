// Time four synchronized producers and one queue consumer without timing thread creation.
const std = @import("std");
const wiz = @import("wizdns");
const Queue = wiz.runtime.shared_queue.Queue(usize);
const time = wiz.platform.compat.time;
const threads = 4;
const items = 1024;
const Round = struct {
    queue: *Queue,
    ready: std.Io.Event = .unset,
    start: std.Io.Event = .unset,
    done: std.Io.Event = .unset,
    started: std.atomic.Value(usize) = .init(0),
    finished: std.atomic.Value(usize) = .init(0),

    fn produce(self: *Round, index: usize) void {
        if (self.started.fetchAdd(1, .acq_rel) + 1 == threads) self.ready.set(std.testing.io);
        self.start.waitUncancelable(std.testing.io);
        for (0..items) |i| if (self.queue.push(index * items + i) != .queued) break;
        if (self.finished.fetchAdd(1, .acq_rel) + 1 == threads) self.done.set(std.testing.io);
    }

    fn measure(self: *Round) !u64 {
        var workers: [threads]std.Thread = undefined;
        var count: usize = 0;
        var values: [threads * items]usize = undefined;
        defer {
            self.start.set(std.testing.io);
            for (workers[0..count]) |worker| worker.join();
            _ = self.queue.drainTo(&values);
        }
        for (&workers, 0..) |*worker, i| {
            worker.* = try std.Thread.spawn(.{}, produce, .{ self, i });
            count += 1;
        }
        self.ready.waitUncancelable(std.testing.io);
        const begin = time.monotonicNs();
        self.start.set(std.testing.io);
        self.done.waitUncancelable(std.testing.io);
        const n = self.queue.drainTo(&values);
        const elapsed = time.monotonicNs() - begin;
        if (n != values.len) return error.QueueCount;
        var seen: [threads * items]bool = @splat(false);
        for (values) |v| {
            if (v >= values.len or seen[v]) return error.QueueMismatch;
            seen[v] = true;
        }
        return elapsed;
    }
};

pub fn run(report: *@import("main.zig").Report) !void {
    var pool = try Queue.Storage.init(std.heap.c_allocator, threads * items);
    defer pool.deinit();
    var queue = Queue.init(&pool);
    defer queue.deinit();
    var warm = Round{ .queue = &queue };
    _ = try warm.measure();
    for (0..report.samples) |sample| {
        var elapsed: u64 = 0;
        var operations: usize = 0;
        while (elapsed < 20 * std.time.ns_per_ms) {
            var round = Round{ .queue = &queue };
            elapsed += try round.measure();
            operations += threads * items;
        }
        try report.append(.{ .suite = "core", .module = "runtime", .workload = "queue_contended", .unit = "item", .sample = sample, .operations = operations, .elapsed_ns = elapsed, .status = "complete" });
    }
}
