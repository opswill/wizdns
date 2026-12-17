// Require send injection evidence on one syscall result rather than unrelated trace lines.
const std = @import("std");
const tmpdir = @import("../../support/core/tmpdir.zig");
const trace = @import("../../support/platform/process_trace.zig");

test "process trace: unrelated EAGAIN and injected results do not prove injected backpressure" {
    var tmp = tmpdir.Tmp.init();
    defer tmp.deinit();
    try tmpdir.writeFile(tmp.dir(), "send.trace", "sendmsg(3, ...) = -1 EAGAIN\nsendmmsg(4, ...) = -1 EINTR (INJECTED)\n");
    try std.testing.expectError(error.MissingInjectedSend, trace.expectInjectedSend(&tmp, "send.trace"));
    try tmpdir.writeFile(tmp.dir(), "send.trace", "sendmsg(3, ...) = -1 EAGAIN (INJECTED)\n");
    try trace.expectInjectedSend(&tmp, "send.trace");
}
