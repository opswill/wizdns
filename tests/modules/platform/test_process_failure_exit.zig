// Verify fatal termination bypasses process cleanup callbacks in a child process.
const std = @import("std");
const probe = @import("../../support/platform/process_probe.zig");
const signal_probe = @import("../../support/platform/signal_probe.zig");
const compat = @import("wizdns").platform.compat;
const process = compat.process;
const death = @import("../../support/core/death_test.zig");

test "platform.process: fatal exit returns status one without exit callbacks" {
    const Run = struct {
        fn execute(_: void) !void {
            try probe.registerForbiddenCleanup();
            process.terminateFailure();
        }
    };
    try death.expectFailure(@src().fn_name, "fatal", 5000, {}, Run.execute);
}

test "platform.wakeup: failed initial notification and dirty rearm terminate after publication" {
    const Run = struct {
        fn execute(rearm: bool) !void {
            var wakeup = try compat.wakeup.WakeupSocket.init();
            defer wakeup.deinit();
            if (rearm) {
                wakeup.trigger();
                wakeup.trigger();
                try compat.net.waitReadable(wakeup.recv_sock, 1000);
            }
            try probe.registerForbiddenCleanup();
            const saved_send_sock = wakeup.send_sock;
            defer compat.socket.close(saved_send_sock);
            wakeup.send_sock = compat.poll.INVALID_FD;
            if (rearm) try wakeup.drain() else wakeup.trigger();
        }
    };
    for ([_]bool{ false, true }) |rearm| {
        try death.expectFailure(@src().fn_name, if (rearm) "rearm" else "initial", 5000, rearm, Run.execute);
    }
}

test "POSIX stop notification failure terminates for explicit and signal requests" {
    try signal_probe.requireCallbacks();
    const Source = enum { stop, failure, signal };
    const Run = struct {
        fn execute(source: Source) !void {
            try compat.signal.init();
            try probe.registerForbiddenCleanup();
            try signal_probe.breakStopNotification();
            switch (source) {
                .stop => compat.signal.requestStop(),
                .failure => compat.signal.requestFailure(),
                .signal => (try signal_probe.Callback.current()).invoke(),
            }
        }
    };
    for (std.enums.values(Source)) |source| {
        try death.expectFailure(@src().fn_name, @tagName(source), 5000, source, Run.execute);
    }
}
