// Verify write-only native registration changes and retirement without read interest.
const std = @import("std");
const backend_fixture = @import("../../support/platform/event_backend.zig");
const compat = @import("wizdns").platform.compat;

fn verifyWriteOnly(remove: bool) !void {
    var backend_state = try backend_fixture.initBackend(compat.events.Backend, std.testing.allocator, 1);
    defer backend_state.deinit();
    const backend = &backend_state.backend;
    var endpoint = try compat.wakeup.WakeupSocket.init();
    defer endpoint.deinit();
    const fd = endpoint.send_sock;
    try backend.register(fd, .{ .slot = 0, .token = 91 }, .{ .write = true, .terminal = false });
    var output: [2]compat.events.Event = undefined;
    if (!remove) {
        // READ is absent; withdrawing and re-enabling WRITE must still work.
        try backend.modify(fd, .{ .slot = 0, .token = 91 }, .{ .terminal = false });
        try std.testing.expectEqual(@as(usize, 0), try backend.wait(&output, 0));
        try backend.modify(fd, .{ .slot = 0, .token = 91 }, .{ .write = true, .terminal = false });
        try std.testing.expectEqual(@as(usize, 1), try backend.wait(&output, 100));
        try std.testing.expectEqual(@as(u64, 91), output[0].ready.token);
        try std.testing.expect(output[0].ready.flags.write);
        try std.testing.expect(!output[0].ready.flags.read);
    }
    try backend.unregister(fd, .{ .slot = 0, .token = 91 });
    try @import("../../support/platform/event_backend.zig").expectDetached(backend, 91);
    try std.testing.expectEqual(@as(usize, 0), try backend.wait(&output, 0));
}

test "event backend: write-only modify preserves delivery without a read filter" {
    try verifyWriteOnly(false);
}

test "event backend: write-only unregister removes the remaining filter" {
    try verifyWriteOnly(true);
}
