// UDP owner initialization and thread-start rollback release all shared and native storage.
const std = @import("std");
const wizdns = @import("wizdns");
const owners = wizdns.internals.ingress.udp_query_owner;
const Runtime = wizdns.internals.runtime.listener.datagram_runtime.Runtime;

fn initialize(allocator: std.mem.Allocator, threaded: bool) !void {
    var capacity: wizdns.runtime.capacity.Capacity = .{ .limit = 1 };
    var connections: wizdns.runtime.capacity.Capacity = .{ .limit = 8 };
    var runtime = Runtime.init(allocator, &connections);
    runtime.configureAdmissionBudget(&capacity, 1);
    var loop = try owners.Loop.init(allocator, 1, 1);
    defer loop.deinit();
    var incoming = try owners.Packets.Storage.init(allocator, 1);
    defer incoming.deinit();
    var completions = try owners.Completions.Storage.init(allocator, 1);
    defer completions.deinit();
    var output_storage = try owners.Packets.Storage.init(allocator, 1);
    defer output_storage.deinit();
    var output = owners.Packets.init(&output_storage);
    defer output.deinit();
    var dispatcher: wizdns.query.Dispatcher = undefined;
    var owner: owners.Owner = undefined;
    var notifications: wizdns.internals.runtime.listener.datagram_socket.ReceiveNotifications = .{};
    try owner.init(&runtime, &dispatcher, "allocation", 0, &incoming, &completions, &output, &loop, &notifications, threaded);
    defer owner.deinit();
    try owner.start();
    owner.requestStop();
    if (!threaded) owner.process();
}

test "UDP owners roll back every initialization allocation for inline and threaded execution" {
    for ([_]bool{ false, true }) |threaded| try std.testing.checkAllAllocationFailures(std.testing.allocator, initialize, .{threaded});
}
