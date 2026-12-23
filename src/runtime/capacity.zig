// Atomic operation admission shared by all owners in one capacity domain.
const std = @import("std");

pub const Capacity = struct {
    limit: usize,
    active: std.atomic.Value(usize) = .init(0),

    pub fn tryAcquire(self: *Capacity) bool {
        return tryAcquireCount(&self.active, self.limit);
    }

    pub fn release(self: *Capacity) void {
        const previous = self.active.fetchSub(1, .acq_rel);
        std.debug.assert(previous != 0);
    }
};

pub fn tryAcquireCount(counter: *std.atomic.Value(usize), limit: usize) bool {
    return tryAcquirePrevious(counter, limit) != null;
}

pub fn tryAcquirePrevious(counter: *std.atomic.Value(usize), limit: usize) ?usize {
    var current = counter.load(.acquire);
    while (current < limit) {
        current = counter.cmpxchgWeak(current, current + 1, .acq_rel, .acquire) orelse return current;
    }
    return null;
}
