// src/runtime/shutdown.zig - 进程停止状态与关闭协调

const std = @import("std");

pub const ShutdownStage = enum(u8) {
    running = 0,
    stopping = 1,
    draining = 2,
    stopped = 3,
};

pub const ShutdownController = struct {
    stage: std.atomic.Value(u8) = std.atomic.Value(u8).init(@backingInt(ShutdownStage.running)),

    pub fn current(self: *const ShutdownController) ShutdownStage {
        return @fromBackingInt(@intCast(self.stage.load(.acquire)));
    }

    pub fn requestStop(self: *ShutdownController) ShutdownStage {
        return self.transition(.running, .stopping);
    }

    pub fn beginDraining(self: *ShutdownController) ShutdownStage {
        return self.transition(.stopping, .draining);
    }

    pub fn finish(self: *ShutdownController) ShutdownStage {
        return self.transition(.draining, .stopped);
    }

    pub fn isStopping(self: *const ShutdownController) bool {
        return self.current() != .running;
    }

    fn transition(self: *ShutdownController, expected: ShutdownStage, target: ShutdownStage) ShutdownStage {
        const observed = self.stage.cmpxchgStrong(
            @backingInt(expected),
            @backingInt(target),
            .acq_rel,
            .acquire,
        );
        return if (observed == null) target else @fromBackingInt(@intCast(observed.?));
    }
};
