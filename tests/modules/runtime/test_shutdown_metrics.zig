// Runtime shutdown metrics tests.

const std = @import("std");
const wizdns = @import("wizdns");

const metrics = wizdns.runtime.metrics;
const shutdown = wizdns.runtime.shutdown;

test "runtime.shutdown: transitions advance only in expected order" {
    var controller = shutdown.ShutdownController{};

    try std.testing.expectEqual(shutdown.ShutdownStage.running, controller.current());
    try std.testing.expect(!controller.isStopping());

    try std.testing.expectEqual(shutdown.ShutdownStage.running, controller.beginDraining());
    try std.testing.expectEqual(shutdown.ShutdownStage.stopping, controller.requestStop());
    try std.testing.expect(controller.isStopping());
    try std.testing.expectEqual(shutdown.ShutdownStage.stopping, controller.requestStop());
    try std.testing.expectEqual(shutdown.ShutdownStage.draining, controller.beginDraining());
    try std.testing.expectEqual(shutdown.ShutdownStage.draining, controller.beginDraining());
    try std.testing.expectEqual(shutdown.ShutdownStage.stopped, controller.finish());
    try std.testing.expectEqual(shutdown.ShutdownStage.stopped, controller.finish());
    try std.testing.expectEqual(shutdown.ShutdownStage.stopped, controller.current());
}

test "runtime.metrics: counters and queue snapshot are reported atomically" {
    var runtime_metrics = metrics.RuntimeMetrics{};
    runtime_metrics.noteActiveInc();
    runtime_metrics.noteActiveInc();
    runtime_metrics.noteActiveDec();
    runtime_metrics.noteInflightInc();
    runtime_metrics.noteInflightInc();
    runtime_metrics.noteInflightDec();
    runtime_metrics.noteWakeup();
    runtime_metrics.noteWakeup();
    runtime_metrics.wait.begin(3, .unknown);
    runtime_metrics.wait.end(2);
    runtime_metrics.wait.begin(3, .unknown);
    runtime_metrics.wait.end(0);

    const snapshot = runtime_metrics.snapshot(.{
        .depth = 3,
        .peak = 5,
        .dropped = 2,
        .max_len = 8,
    });

    try std.testing.expectEqual(@as(usize, 1), snapshot.active_units);
    try std.testing.expectEqual(@as(usize, 1), snapshot.inflight_jobs);
    try std.testing.expectEqual(@as(u64, 2), snapshot.wakeups);
    try std.testing.expectEqual(@as(u64, 2), snapshot.wait.calls);
    try std.testing.expectEqual(@as(u64, 1), snapshot.wait.empty_returns);
    try std.testing.expectEqual(@as(u64, 2), snapshot.wait.ready_entries);
    try std.testing.expectEqual(@as(u64, 6), snapshot.wait.fd_samples);
    try std.testing.expectEqual(@as(u64, 3), snapshot.wait.fd_peak);
    try std.testing.expectEqual(@as(usize, 3), snapshot.queue.depth);
    try std.testing.expectEqual(@as(usize, 5), snapshot.queue.peak);
    try std.testing.expectEqual(@as(usize, 2), snapshot.queue.dropped);
    try std.testing.expectEqual(@as(usize, 8), snapshot.queue.max_len);
}
