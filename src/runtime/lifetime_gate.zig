// Atomic admission and retained-use count sharing one close/acquire linearization point.
const std = @import("std");

pub const LifetimeGate = struct {
    const closed_bit: usize = @as(usize, 1) << (@bitSizeOf(usize) - 1);
    const count_mask = closed_bit - 1;
    state: std.atomic.Value(usize) = .init(0),
    drain_mutex: std.Io.Mutex = .init,
    drained: std.Io.Condition = .init,

    /// Success retains the protected storage until release. False means admission is closed.
    pub fn acquire(self: *LifetimeGate) !bool {
        var current = self.state.load(.acquire);
        while (true) {
            if (current & closed_bit != 0) return false;
            if (current & count_mask == count_mask) return error.ReferenceLimit;
            current = self.state.cmpxchgWeak(current, current + 1, .acq_rel, .acquire) orelse return true;
        }
    }

    pub fn release(self: *LifetimeGate) void {
        var current = self.state.load(.acquire);
        while (true) {
            const count = current & count_mask;
            std.debug.assert(count != 0);
            // Only the final release after close() needs drain_mutex to wake waitDrained().
            if ((current & closed_bit) != 0 and count == 1) break;
            current = self.state.cmpxchgWeak(current, current - 1, .acq_rel, .acquire) orelse return;
        }
        self.drain_mutex.lockUncancelable(std.Options.debug_io);
        defer self.drain_mutex.unlock(std.Options.debug_io);
        const previous = self.state.fetchSub(1, .acq_rel);
        std.debug.assert(previous & count_mask != 0);
        if (previous & count_mask == 1) self.drained.broadcast(std.Options.debug_io);
    }

    /// Lifecycle owner only, after close and before destruction. No owner lock
    /// needed by publishers may be held here. Includes the final release notification.
    pub fn waitDrained(self: *LifetimeGate) void {
        self.drain_mutex.lockUncancelable(std.Options.debug_io);
        defer self.drain_mutex.unlock(std.Options.debug_io);
        std.debug.assert(self.isClosed());
        while (self.users() != 0) self.drained.waitUncancelable(std.Options.debug_io, &self.drain_mutex);
    }

    /// Caller must already retain a use. Derives a completion/child use even
    /// after admission closes; it does not admit an unrelated publisher.
    pub fn retain(self: *LifetimeGate) !void {
        var current = self.state.load(.acquire);
        while (true) {
            const count = current & count_mask;
            if (count == 0) return error.NoLifetimeReference;
            if (count == count_mask) return error.ReferenceLimit;
            current = self.state.cmpxchgWeak(current, current + 1, .acq_rel, .acquire) orelse return;
        }
    }

    /// Prevents new acquisitions and returns the number already retained.
    /// Storage remains live until those users release; closing alone is not a drain proof.
    pub fn close(self: *LifetimeGate) usize {
        return self.state.fetchOr(closed_bit, .acq_rel) & count_mask;
    }

    /// Lifecycle owner only, serialized with close. Retained references are preserved.
    pub fn reopen(self: *LifetimeGate) void {
        _ = self.state.fetchAnd(count_mask, .acq_rel);
    }

    pub fn users(self: *const LifetimeGate) usize {
        return self.state.load(.acquire) & count_mask;
    }

    pub fn isClosed(self: *const LifetimeGate) bool {
        return self.state.load(.acquire) & closed_bit != 0;
    }
};
