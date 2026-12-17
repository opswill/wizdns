// Windows notification API failures preserve registration ownership and bounded completion storage.
const std = @import("std");
const compat = @import("wizdns").platform.compat;

const notifications = @import("../../support/platform/event_notifications.zig");
const Fixture = notifications.Fixture;

test "Windows notifications: batch and individual registration failures remain distinguishable" {
    if (!Fixture.supported) return notifications.requireSupported();
    var native = try Fixture.mock();
    defer std.testing.allocator.free(native.entries);
    inline for (Fixture.registration_failures) |case| {
        for ([_]bool{ false, true }) |individual| {
            Fixture.reset();
            if (individual) Fixture.registration_error = case[0] else Fixture.batch_error = case[0];
            var state: usize = 0;
            try std.testing.expectError(case[1], native.update(compat.poll.INVALID_FD, 1, .{ .read = true }, &state));
            try std.testing.expectEqual(@as(usize, 0), state);
            try std.testing.expect(try native.remove(compat.poll.INVALID_FD, 1, &state));
        }
    }
}

test "Windows notifications: empty interest disables without losing registration ownership" {
    if (!Fixture.supported) return notifications.requireSupported();
    var native = try Fixture.mock();
    defer std.testing.allocator.free(native.entries);
    Fixture.reset();
    var state: usize = 0;
    try native.update(compat.poll.INVALID_FD, 1, .{ .terminal = false }, &state);
    try std.testing.expectEqual(@as(usize, 0), Fixture.operations);
    try std.testing.expect(try native.remove(compat.poll.INVALID_FD, 1, &state));
    try native.update(compat.poll.INVALID_FD, 1, .{ .read = true }, &state);
    Fixture.registration_error = Fixture.errors.invalid_parameter;
    try std.testing.expectError(error.InvalidEventRegistration, native.update(compat.poll.INVALID_FD, 1, .{ .terminal = false }, &state));
    try std.testing.expectEqual(@as(usize, 1), state);
    Fixture.registration_error = 0;
    try native.update(compat.poll.INVALID_FD, 1, .{ .terminal = false }, &state);
    try std.testing.expectEqual(Fixture.Operation.disable, Fixture.last_operation);
    try std.testing.expectEqual(@as(u16, 0), Fixture.last_filter);
    try std.testing.expectEqual(@as(u8, 0), Fixture.last_trigger);
    const operations = Fixture.operations;
    try native.update(compat.poll.INVALID_FD, 1, .{ .terminal = false }, &state);
    try std.testing.expectEqual(operations, Fixture.operations);
    try native.update(compat.poll.INVALID_FD, 1, .{ .read = true, .terminal = false }, &state);
    try std.testing.expectEqual(Fixture.Operation.enable, Fixture.last_operation);
    try std.testing.expectEqual(Fixture.read_filter, Fixture.last_filter);
    try native.update(compat.poll.INVALID_FD, 1, .{ .terminal = false }, &state);
    try std.testing.expect(!try native.remove(compat.poll.INVALID_FD, 1, &state));
    try std.testing.expectEqual(Fixture.Operation.remove, Fixture.last_operation);
    try std.testing.expectEqual(@as(u8, 0), Fixture.last_trigger);
}

test "Windows notifications: TCP terminal pause rearm and removal preserve unread data" {
    if (!Fixture.supported) return notifications.requireSupported();
    const pair = try @import("../../support/core/tcp_pair.zig").TcpPair.init();
    defer compat.socket.close(pair.local);
    var peer_open = true;
    defer if (peer_open) compat.socket.close(pair.peer);
    var native = try Fixture.init();
    defer native.deinit(std.testing.allocator);
    var state: usize = 0;
    try native.update(pair.local, 1, .{ .terminal = true }, &state);
    try std.testing.expectEqual(@as(usize, 1), try compat.net.send(pair.peer, "x", 0));
    compat.socket.close(pair.peer);
    peer_open = false;
    var output: [1]compat.events.NativeEvent = undefined;
    try std.testing.expectEqual(@as(usize, 1), try native.wait(&output, 1000));
    try std.testing.expect(output[0].flags.terminal);
    try native.update(pair.local, 1, .{ .terminal = false }, &state);
    // A completion already queued before DISABLE may still arrive, but must not recur.
    _ = try native.wait(&output, 0);
    try std.testing.expectEqual(@as(usize, 0), try native.wait(&output, 0));
    try native.update(pair.local, 1, .{ .read = true, .terminal = false }, &state);
    try std.testing.expectEqual(@as(usize, 1), try native.wait(&output, 1000));
    try std.testing.expect(output[0].flags.read);
    var byte: [1]u8 = undefined;
    try std.testing.expectEqual(@as(usize, 1), try compat.net.recv(pair.local, &byte, 0));
    try std.testing.expectEqual(@as(u8, 'x'), byte[0]);
    try std.testing.expect(!try native.remove(pair.local, 1, &state));
    for (0..8) |_| {
        if (try native.wait(&output, 1000) != 0 and output[0].detached) return;
    }
    return error.MissingRetirement;
}

test "Windows notifications: failed modification and REMOVE never acknowledge retirement" {
    if (!Fixture.supported) return notifications.requireSupported();
    var native = try Fixture.mock();
    defer std.testing.allocator.free(native.entries);
    Fixture.reset();
    var state: usize = 0;
    try native.update(compat.poll.INVALID_FD, 1, .{ .read = true }, &state);
    try std.testing.expectEqual(@as(usize, 1), state);
    Fixture.registration_error = Fixture.errors.unsupported_provider;
    try std.testing.expectError(error.UnsupportedSocketProvider, native.update(compat.poll.INVALID_FD, 1, .{ .write = true }, &state));
    try std.testing.expectEqual(@as(usize, 1), state);
    try std.testing.expectError(error.UnsupportedSocketProvider, native.remove(compat.poll.INVALID_FD, 1, &state));
    try std.testing.expectEqual(@as(usize, 1), state);
    Fixture.registration_error = 0;
    Fixture.batch_error = Fixture.errors.wait_timeout;
    try std.testing.expect(!try native.remove(compat.poll.INVALID_FD, 1, &state));
    try std.testing.expectEqual(@as(usize, 1), state);
}

test "Windows notifications: completion count is bounded by allocated OS storage" {
    if (!Fixture.supported) return notifications.requireSupported();
    var native = try Fixture.mock();
    defer std.testing.allocator.free(native.entries);
    Fixture.reset();
    var output: [4]compat.events.NativeEvent = undefined;
    try std.testing.expectEqual(@as(usize, 0), try native.wait(&output, 0));
    try std.testing.expectEqual(@as(u32, 1), Fixture.requested_count);
    Fixture.reported_count = 2;
    try std.testing.expectError(error.InvalidEventCount, native.wait(&output, 0));
    try std.testing.expectError(error.EmptyEventBuffer, native.wait(&.{}, 0));
}
