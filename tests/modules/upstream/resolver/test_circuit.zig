// Upstream circuit tests.

const std = @import("std");
const compat_atomic = @import("wizdns").platform.compat.atomic;
const ti = @import("wizdns").internals;

const circuit = ti.upstream.resolver.circuit;
const resolver_metrics = ti.upstream.resolver.metrics;

test "upstream.resolver.circuit: closed circuit enters no probe" {
    var open_until = compat_atomic.Value(u64).init(0);
    var half_open = std.atomic.Value(u32).init(0);
    var rejected = compat_atomic.Value(u64).init(0);

    try std.testing.expect(!try circuit.tryEnter(&open_until, &half_open, &rejected, 1, 10));
    try std.testing.expectEqual(resolver_metrics.CircuitState.closed, circuit.state(&open_until, &half_open, 10));
    try std.testing.expectEqual(@as(u64, 0), rejected.load(.monotonic));
}

test "upstream.resolver.circuit: open circuit rejects until half-open capacity is available" {
    var open_until = compat_atomic.Value(u64).init(100);
    var half_open = std.atomic.Value(u32).init(0);
    var rejected = compat_atomic.Value(u64).init(0);

    try std.testing.expectError(error.CircuitOpen, circuit.tryEnter(&open_until, &half_open, &rejected, 1, 99));
    try std.testing.expectEqual(@as(u64, 1), rejected.load(.monotonic));
    try std.testing.expectEqual(resolver_metrics.CircuitState.open, circuit.state(&open_until, &half_open, 99));

    try std.testing.expect(try circuit.tryEnter(&open_until, &half_open, &rejected, 1, 100));
    try std.testing.expectEqual(@as(u32, 1), half_open.load(.monotonic));
    try std.testing.expectEqual(resolver_metrics.CircuitState.half_open, circuit.state(&open_until, &half_open, 100));

    try std.testing.expectError(error.CircuitOpen, circuit.tryEnter(&open_until, &half_open, &rejected, 1, 101));
    try std.testing.expectEqual(@as(u64, 2), rejected.load(.monotonic));

    circuit.rollbackProbe(&half_open, true);
    try std.testing.expectEqual(@as(u32, 0), half_open.load(.monotonic));
}

test "upstream.resolver.circuit: success closes probe and failure opens circuit" {
    var failures = std.atomic.Value(u32).init(0);
    var open_until = compat_atomic.Value(u64).init(0);
    var half_open = std.atomic.Value(u32).init(1);
    var open_total = compat_atomic.Value(u64).init(0);
    var half_open_success = compat_atomic.Value(u64).init(0);
    var half_open_failure = compat_atomic.Value(u64).init(0);

    circuit.noteSuccess(&failures, &open_until, &half_open, &half_open_success, true);
    try std.testing.expectEqual(@as(u32, 0), failures.load(.monotonic));
    try std.testing.expectEqual(@as(u64, 0), open_until.load(.monotonic));
    try std.testing.expectEqual(@as(u32, 0), half_open.load(.monotonic));
    try std.testing.expectEqual(@as(u64, 1), half_open_success.load(.monotonic));

    circuit.noteFailure(&failures, &open_until, &half_open, &open_total, &half_open_failure, 2, 500, false);
    try std.testing.expectEqual(@as(u32, 1), failures.load(.monotonic));
    try std.testing.expectEqual(@as(u64, 0), open_until.load(.monotonic));

    circuit.noteFailure(&failures, &open_until, &half_open, &open_total, &half_open_failure, 2, 500, false);
    try std.testing.expectEqual(@as(u32, 0), failures.load(.monotonic));
    try std.testing.expectEqual(@as(u64, 500), open_until.load(.monotonic));
    try std.testing.expectEqual(@as(u64, 1), open_total.load(.monotonic));

    half_open.store(1, .release);
    circuit.noteFailure(&failures, &open_until, &half_open, &open_total, &half_open_failure, 2, 900, true);
    try std.testing.expectEqual(@as(u32, 0), half_open.load(.monotonic));
    try std.testing.expectEqual(@as(u64, 900), open_until.load(.monotonic));
    try std.testing.expectEqual(@as(u64, 2), open_total.load(.monotonic));
    try std.testing.expectEqual(@as(u64, 1), half_open_failure.load(.monotonic));
}
