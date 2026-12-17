// Death fixtures isolate one selected case and reject accidental return errors and deadline kills.
const std = @import("std");
const process = @import("wizdns").platform.compat.process;
const death = @import("../../support/core/death_test.zig");
const Mode = enum { fatal, returned, failed, timeout };
fn execute(mode: Mode) !void {
    switch (mode) {
        .fatal => process.terminateFailure(),
        .returned => return,
        .failed => return error.InjectedDeathFixtureFailure,
        .timeout => try std.Io.sleep(std.testing.io, .fromSeconds(30), .awake),
    }
}

test "death fixture accepts fatal exit" {
    try death.expectFailure(@src().fn_name, "fatal", 5000, Mode.fatal, execute);
}

test "death fixture rejects unexpected return" {
    try std.testing.expectError(error.UnexpectedDeathTestExit, death.expectFailure(@src().fn_name, "returned", 5000, Mode.returned, execute));
}

test "death fixture rejects callback errors" {
    try std.testing.expectError(error.UnexpectedDeathTestExit, death.expectFailure(@src().fn_name, "failed", 5000, Mode.failed, execute));
}

test "death fixture rejects a deadline kill even when its exit status is one" {
    try std.testing.expectError(error.DeathTestTimeout, death.expectFailure(@src().fn_name, "timeout", 1000, Mode.timeout, execute));
}
