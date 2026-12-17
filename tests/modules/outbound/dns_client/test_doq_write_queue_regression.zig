// DoQ writable links and borrowed send snapshots stay bounded and stable across mutation and error unwinding.
const std = @import("std");
const dns = @import("wizdns").internals.outbound.dns_client;
const write_queue = dns.doq_write_queue;

test "DoQ write queue: full stable storage snapshots survive callback-style removal and insertion without allocation" {
    var failing = std.testing.FailingAllocator.init(std.testing.allocator, .{});
    const storage = try dns.request_objects.Storage.create(failing.allocator(), 258);
    defer storage.destroy();
    var queue: write_queue.Queue = .{};
    var values: [257]*dns.doq_stream.StreamContext = undefined;
    failing.fail_index = failing.alloc_index;
    failing.resize_fail_index = failing.resize_index;
    for (&values, 0..) |*value, index| {
        value.* = try storage.acquire(.doq);
        value.*.token = index;
        queue.mark(value.*);
        queue.mark(value.*);
    }
    const newcomer = try storage.acquire(.doq);
    var snapshot = queue.snapshot();
    defer snapshot.clear();
    for ([_]usize{ 0, 128, 256 }) |index| queue.remove(values[index]);
    queue.mark(newcomer);
    for (0..values.len) |index| {
        const value = snapshot.pop().?;
        try std.testing.expectEqual(index, value.token);
        try std.testing.expect(value.send_next == null);
        queue.remove(value);
        storage.discard(.doq, value);
    }
    try std.testing.expect(snapshot.head == null and snapshot.tail == null);
    try std.testing.expect(queue.list.first == &newcomer.write_link);
    try std.testing.expect(queue.list.last == &newcomer.write_link);
    queue.clear();
    queue.clear();
    try std.testing.expect(!newcomer.write_pending);
    storage.discard(.doq, newcomer);
    try std.testing.expectEqual(0, storage.used);
    try std.testing.expect(!failing.has_induced_failure);
}

fn failAfterFirst(snapshot: *write_queue.Snapshot, allocator: std.mem.Allocator) !void {
    defer snapshot.clear();
    _ = snapshot.pop().?;
    const bytes = try allocator.alloc(u8, 1);
    allocator.free(bytes);
}

test "DoQ write queue: failed send scope drops every snapshot reference while writable objects keep their buffers" {
    const a = std.testing.allocator;
    const storage = try dns.request_objects.Storage.create(a, 3);
    defer storage.destroy();
    var queue: write_queue.Queue = .{};
    var values: [3]*dns.doq_stream.StreamContext = undefined;
    for (&values) |*value| {
        value.* = try storage.acquire(.doq);
        try value.*.prepare(&.{ 0x12, 0x34 }, 1000);
        queue.mark(value.*);
    }
    var snapshot = queue.snapshot();
    var failing = std.testing.FailingAllocator.init(a, .{ .fail_index = 0 });
    try std.testing.expectError(error.OutOfMemory, failAfterFirst(&snapshot, failing.allocator()));
    try std.testing.expect(snapshot.head == null and snapshot.tail == null);
    try std.testing.expectEqual(3, storage.used);
    for (values) |value| {
        try std.testing.expect(value.send_next == null);
        try std.testing.expect(value.write_pending);
        try std.testing.expectEqualSlices(u8, &.{ 0, 2, 0, 0 }, value.request_data);
    }
    queue.clear();
    for (values) |value| storage.discard(.doq, value);
    try std.testing.expect(queue.list.first == null and queue.list.last == null);
    try std.testing.expectEqual(0, storage.used);
}
