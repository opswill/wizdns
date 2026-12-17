// Atomic wait-set observations shared by owner threads without protocol dependencies.
const std = @import("std");
const compat_atomic = @import("../platform/mod.zig").compat.atomic;

pub const Backend = enum { unknown, epoll, kqueue, iocp, poll, wsapoll };
pub const backend_count = @typeInfo(Backend).@"enum".field_names.len;
pub const poll_backend: Backend = if (@import("builtin").os.tag == .windows) .wsapoll else .poll;

pub const Fallback = enum { unsupported_backend, unsupported_provider, other };
pub const fallback_count = @typeInfo(Fallback).@"enum".field_names.len;

pub fn fallbackReason(err: ?anyerror) ?Fallback {
    return if (err) |reason| switch (reason) {
        error.UnsupportedEventBackend => .unsupported_backend,
        error.UnsupportedSocketProvider => .unsupported_provider,
        else => .other,
    } else null;
}

pub const InstanceState = struct {
    backend: Backend = .unknown,
    fallback: ?Fallback = null,
    migrating: bool = false,
};

pub const Snapshot = struct {
    backend_calls: [backend_count]u64 = @splat(0),
    backend_instances: [backend_count]u64 = @splat(0),
    fallback_instances: [backend_count]u64 = @splat(0),
    migrating_instances: [backend_count]u64 = @splat(0),
    fallback_reasons: [fallback_count]u64 = @splat(0),
    /// Live owner resources, including watches awaiting consumed retirement acknowledgements.
    watches: u64 = 0,
    ready_objects: u64 = 0,
    retiring_watches: u64 = 0,
    calls: u64 = 0,
    ready_entries: u64 = 0,
    empty_returns: u64 = 0,
    errors: u64 = 0,
    fd_samples: u64 = 0,
    fd_peak: u64 = 0,
};

pub const WaitMetrics = struct {
    backend_calls: [backend_count]compat_atomic.Value(u64) = @splat(.init(0)),
    backend_instances: [backend_count]compat_atomic.Value(u64) = @splat(.init(0)),
    fallback_instances: [backend_count]compat_atomic.Value(u64) = @splat(.init(0)),
    migrating_instances: [backend_count]compat_atomic.Value(u64) = @splat(.init(0)),
    fallback_reasons: [fallback_count]compat_atomic.Value(u64) = @splat(.init(0)),
    watches: compat_atomic.Value(u64) = .init(0),
    ready_objects: compat_atomic.Value(u64) = .init(0),
    retiring_watches: compat_atomic.Value(u64) = .init(0),
    ready_entries: compat_atomic.Value(u64) = .init(0),
    empty_returns: compat_atomic.Value(u64) = .init(0),
    errors: compat_atomic.Value(u64) = .init(0),
    fd_samples: compat_atomic.Value(u64) = .init(0),
    fd_peak: compat_atomic.Value(u64) = .init(0),

    /// Record the caller-provided wait-set sample, including control handles.
    /// Native owners include retained watches; poll callers provide the actual array length.
    pub fn begin(self: *WaitMetrics, fd_count: usize, backend: Backend) void {
        _ = self.backend_calls[@backingInt(backend)].fetchAdd(1, .monotonic);
        _ = self.fd_samples.fetchAdd(fd_count, .monotonic);
        var peak = self.fd_peak.load(.monotonic);
        while (fd_count > peak) {
            peak = self.fd_peak.cmpxchgWeak(peak, fd_count, .monotonic, .monotonic) orelse break;
        }
    }

    /// Null records an error, including interruption; zero records an empty return.
    pub fn end(self: *WaitMetrics, ready_count: ?usize) void {
        if (ready_count) |count| {
            if (count == 0) {
                _ = self.empty_returns.fetchAdd(1, .monotonic);
            } else {
                _ = self.ready_entries.fetchAdd(count, .monotonic);
            }
        } else {
            _ = self.errors.fetchAdd(1, .monotonic);
        }
    }

    /// Concurrent fields are individually coherent, not an atomic multi-field snapshot.
    pub fn snapshot(self: *const WaitMetrics) Snapshot {
        var counts: [backend_count]u64 = undefined;
        var calls: u64 = 0;
        for (&counts, &self.backend_calls) |*count, *counter| {
            count.* = counter.load(.monotonic);
            calls +%= count.*;
        }
        var instances: [backend_count]u64 = undefined;
        var fallbacks: [backend_count]u64 = undefined;
        for (&instances, &self.backend_instances) |*count, *counter| count.* = counter.load(.monotonic);
        for (&fallbacks, &self.fallback_instances) |*count, *counter| count.* = counter.load(.monotonic);
        var migrating: [backend_count]u64 = undefined;
        var reasons: [fallback_count]u64 = undefined;
        for (&migrating, &self.migrating_instances) |*count, *counter| count.* = counter.load(.monotonic);
        for (&reasons, &self.fallback_reasons) |*count, *counter| count.* = counter.load(.monotonic);
        return .{
            .migrating_instances = migrating,
            .fallback_reasons = reasons,
            .backend_calls = counts,
            .backend_instances = instances,
            .fallback_instances = fallbacks,
            .watches = self.watches.load(.monotonic),
            .ready_objects = self.ready_objects.load(.monotonic),
            .retiring_watches = self.retiring_watches.load(.monotonic),
            .calls = calls,
            .ready_entries = self.ready_entries.load(.monotonic),
            .empty_returns = self.empty_returns.load(.monotonic),
            .errors = self.errors.load(.monotonic),
            .fd_samples = self.fd_samples.load(.monotonic),
            .fd_peak = self.fd_peak.load(.monotonic),
        };
    }
};

/// Move-only owner-thread registration; metrics storage must outlive deinit.
/// Counts active owner executors, not sockets, historical waits or OS handles.
pub const Instance = struct {
    metrics: ?*WaitMetrics = null,
    state: InstanceState = .{},

    pub fn init(metrics: *WaitMetrics, state: InstanceState) Instance {
        const index = @backingInt(state.backend);
        _ = metrics.backend_instances[index].fetchAdd(1, .monotonic);
        if (state.fallback) |reason| {
            _ = metrics.fallback_instances[index].fetchAdd(1, .monotonic);
            _ = metrics.fallback_reasons[@backingInt(reason)].fetchAdd(1, .monotonic);
        }
        if (state.migrating) _ = metrics.migrating_instances[index].fetchAdd(1, .monotonic);
        return .{ .metrics = metrics, .state = state };
    }

    pub fn update(self: *Instance, state: InstanceState) void {
        const metrics = self.metrics orelse return;
        if (std.meta.eql(state, self.state)) return;
        self.deinit();
        self.* = init(metrics, state);
    }

    pub fn deinit(self: *Instance) void {
        const metrics = self.metrics orelse return;
        self.metrics = null;
        const index = @backingInt(self.state.backend);
        _ = metrics.backend_instances[index].fetchSub(1, .monotonic);
        if (self.state.fallback) |reason| {
            _ = metrics.fallback_instances[index].fetchSub(1, .monotonic);
            _ = metrics.fallback_reasons[@backingInt(reason)].fetchSub(1, .monotonic);
        }
        if (self.state.migrating) _ = metrics.migrating_instances[index].fetchSub(1, .monotonic);
    }
};
