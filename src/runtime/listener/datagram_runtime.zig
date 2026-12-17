// runtime/listener/datagram_runtime.zig - UDP/QUIC datagram 运行时调度

const std = @import("std");
const Capacity = @import("../capacity.zig").Capacity;
const metrics = @import("../metrics.zig");
const shutdown = @import("../shutdown.zig");

//
// - DatagramRuntime is the shared listener skeleton for UDP / DoH3 / DoQ.
// - runtime owns the packet socket event loop, stop/drain, and admission/result budgets.
// - protocol code keeps request parsing, connection maps, flush policy, and protocol-specific stream state.
pub const Runtime = struct {
    allocator: std.mem.Allocator,
    shutdown_state: shutdown.ShutdownController = .{},
    runtime_metrics: metrics.RuntimeMetrics = .{},
    queries: ?*Capacity = null,
    connections: *Capacity,

    pub fn init(allocator: std.mem.Allocator, connections: *Capacity) Runtime {
        return .{
            .allocator = allocator,
            .connections = connections,
        };
    }

    /// Bind before DNS admission; the shared domain must outlive all owners and completions.
    pub fn configureAdmissionBudget(self: *Runtime, queries: *Capacity, result_limit: usize) void {
        self.queries = queries;
        self.runtime_metrics.noteAdmissionHardCaps(queries.limit, result_limit);
    }

    pub fn syncActiveUnits(self: *Runtime, active_units: usize) void {
        self.runtime_metrics.active_units.store(active_units, .release);
    }

    pub fn tryAdmitInflightQuery(self: *Runtime) !void {
        if (!self.queries.?.tryAcquire()) {
            self.runtime_metrics.noteAdmissionRejectedIngressQueue();
            return error.ListenerAdmissionActiveUnitsExceeded;
        }
        self.runtime_metrics.noteInflightInc();
    }

    pub fn finishInflightQuery(self: *Runtime) void {
        self.runtime_metrics.noteInflightDec();
        self.queries.?.release();
    }

    pub fn currentAdmissionResultBudget(self: *const Runtime) usize {
        return self.runtime_metrics.admission_hard_result_queue.load(.acquire);
    }

    pub fn tryAdmitResultEnqueue(self: *Runtime, result: metrics.QueueMetrics) !void {
        const target_result = self.currentAdmissionResultBudget();
        if (target_result != 0 and result.depth >= target_result) {
            self.runtime_metrics.noteAdmissionRejectedResultQueue();
            return error.ListenerAdmissionResultQueueExceeded;
        }
    }
};
