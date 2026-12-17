// Invalidates cached policy results after resource snapshots change.

const compat_atomic = @import("../platform/mod.zig").compat.atomic;

var value: compat_atomic.Value(u64) = compat_atomic.Value(u64).init(1);

pub fn current() u64 {
    return value.load(.acquire);
}

pub fn bump() u64 {
    return value.fetchAdd(1, .acq_rel) + 1;
}
