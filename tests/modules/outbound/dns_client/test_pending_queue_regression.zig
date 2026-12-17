// Intrusive pending FIFO preserves owner order and cancels any position without allocation or socket progress.
const std = @import("std");
const dns = @import("wizdns").internals.outbound.dns_client;

const protocols = .{
    .{ dns.doh1_driver.Doh1AsyncDriver, .doh1 },
    .{ dns.doh2_driver.DohAsyncDriver, .doh2 },
    .{ dns.doh3_driver.Doh3AsyncDriver, .doh3 },
    .{ dns.doq_driver.DoqAsyncDriver, .doq },
};

fn pending(client: anytype) if (@hasField(@TypeOf(client.*), "pending_requests")) @TypeOf(&client.pending_requests) else @TypeOf(&client.pending_streams) {
    return if (@hasField(@TypeOf(client.*), "pending_requests")) &client.pending_requests else &client.pending_streams;
}

test "pending FIFO: head middle tail removal and owner transfer preserve order without allocating" {
    inline for (.{ .doh1, .doh2, .doh3, .doq }) |kind| {
        var failing = std.testing.FailingAllocator.init(std.testing.allocator, .{});
        const storage = try dns.request_objects.Storage.create(failing.allocator(), 257);
        defer storage.destroy();
        const Context = switch (kind) {
            .doh1 => dns.doh1_request_context.RequestContext,
            .doh2 => dns.doh2_stream.StreamContext,
            .doh3 => dns.doh3_stream.StreamContext,
            .doq => dns.doq_stream.StreamContext,
            else => unreachable,
        };
        var queue: @import("wizdns").runtime.intrusive_list.List(Context, "pending_link") = .{};
        var transferred: @import("wizdns").runtime.intrusive_list.List(Context, "pending_link") = .{};
        var values: [257]*Context = undefined;
        failing.fail_index = failing.alloc_index;
        failing.resize_fail_index = failing.resize_index;
        for (&values, 0..) |*value, index| {
            value.* = try storage.acquire(kind);
            value.*.token = index;
            queue.push(value.*);
        }
        for ([_]usize{ 0, 128, 256 }) |index| {
            queue.remove(values[index]);
            try std.testing.expect(values[index].pending_link.prev == null);
            try std.testing.expect(values[index].pending_link.next == null);
            transferred.push(values[index]);
        }
        try std.testing.expectEqual(254, queue.len);
        try std.testing.expectEqual(1, queue.head.?.token);
        try std.testing.expectEqual(255, queue.tail.?.token);
        for (0..257) |index| {
            if (index == 0 or index == 128 or index == 256) continue;
            const value = queue.pop().?;
            try std.testing.expectEqual(index, value.token);
            storage.discard(kind, value);
        }
        try std.testing.expect(queue.head == null and queue.tail == null and queue.len == 0);
        for ([_]usize{ 0, 128, 256 }) |index| {
            const value = transferred.pop().?;
            try std.testing.expectEqual(index, value.token);
            storage.discard(kind, value);
        }
        try std.testing.expect(transferred.head == null and transferred.tail == null and transferred.pop() == null);
        try std.testing.expectEqual(0, storage.used);
        try std.testing.expect(!failing.has_induced_failure);
    }
}

test "pending FIFO: cancel removes a sibling directly and preserves sibling records and deadlines" {
    const a = std.testing.allocator;
    inline for (protocols) |entry| {
        const objects = try dns.request_objects.Storage.create(a, 4);
        defer objects.destroy();
        var records = try dns.async_request_tracker.Records(dns.async_request_tracker.Record).Storage.init(a, 4);
        defer records.deinit();
        const driver = try entry[0].init(std.testing.io, a, .{ .protocol = entry[1], .address = "127.0.0.1", .port = 443, .tls_config = .{}, .request_storage = &records, .request_objects = objects });
        defer driver.asDriver().deinit();
        const deadline = std.math.maxInt(u64);
        for (0..4) |index| try driver.asDriver().submit(.{ .token = index + 1, .request_id = "PENDING1".*, .dns_query = &.{ 0x12, 0x34 }, .deadline_ns = deadline }, a);
        var failing = std.testing.FailingAllocator.init(a, .{ .fail_index = 0, .resize_fail_index = 0 });
        driver.client.allocator = failing.allocator();
        defer driver.client.allocator = a;
        driver.asDriver().cancel(2);
        driver.asDriver().cancel(2);
        try std.testing.expect(driver.asDriver().hasWork());
        try std.testing.expectEqual(1, driver.client.readyCount());
        const queue = pending(&driver.client);
        try std.testing.expectEqual(3, queue.len);
        try std.testing.expectEqual(1, queue.head.?.token);
        try std.testing.expectEqual(3, queue.head.?.pending_link.next.?.token);
        try std.testing.expectEqual(4, queue.tail.?.token);
        const request_deadline = if (entry[1] == .doh1) driver.requests.nextDeadline() else driver.client.schedule.nextDeadline();
        try std.testing.expectEqual(deadline, request_deadline.?);
        var out: std.ArrayList(dns.async_driver.QueryResponse) = .empty;
        defer out.deinit(a);
        try driver.drainReady(0, a, &out);
        try std.testing.expectEqual(1, out.items.len);
        try std.testing.expectEqual(2, out.items[0].token);
        try std.testing.expectEqual(if (entry[1] == .doh1) error.Canceled else error.Timeout, out.items[0].err.?);
        try std.testing.expectEqual(3, driver.requests.count);
        try std.testing.expectEqual(3, objects.used);
        try std.testing.expect(!failing.has_induced_failure);
    }
}

test "pending FIFO: cancel leaves runnable completion without socket readiness or handshake progress" {
    const a = std.testing.allocator;
    inline for (protocols) |entry| {
        const driver = try entry[0].init(std.testing.io, a, .{ .protocol = entry[1], .address = "127.0.0.1", .port = 443, .tls_config = .{}, .request_capacity = 2 });
        defer driver.asDriver().deinit();
        const api = driver.asDriver();
        try api.submit(.{ .token = 1, .request_id = "PENDING2".*, .dns_query = &.{ 0x12, 0x34 }, .deadline_ns = std.math.maxInt(u64) }, a);
        if (entry[1] == .doh1 or entry[1] == .doh2) try std.testing.expect(api.pollFd() == null);
        api.cancel(1);
        try std.testing.expectEqual(0, pending(&driver.client).len);
        try std.testing.expect(api.hasWork());
        var out: std.ArrayList(dns.async_driver.QueryResponse) = .empty;
        defer out.deinit(a);
        try api.onEvent(0, .{}, a, &out);
        try std.testing.expectEqual(1, out.items.len);
        try std.testing.expectEqual(1, out.items[0].token);
        try std.testing.expectEqual(if (entry[1] == .doh1) error.Canceled else error.Timeout, out.items[0].err.?);
        try std.testing.expectEqual(0, driver.requests.count);
        try std.testing.expectEqual(0, driver.client.objects.used);
        try std.testing.expect(!api.hasWork());
        try std.testing.expect(api.pollFd() == null);
    }
}
