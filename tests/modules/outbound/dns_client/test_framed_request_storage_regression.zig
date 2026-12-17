// Shared TCP/DoT requests retain terminal storage and preserve pipeline identity, cancellation and ownership.
const std = @import("std");
const dns = @import("wizdns").internals.outbound.dns_client;
const Requests = dns.dns_stream_queues.Requests;
const Storage = dns.request_objects.Storage;
const query = [_]u8{ 0x44, 0x44, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0, 1, 'a', 0, 0, 1, 0, 1 };
const answer = [_]u8{ 0x44, 0x44, 0x81, 0x80, 0, 1, 0, 0, 0, 0, 0, 0, 1, 'a', 0, 0, 1, 0, 1 };

fn init(a: std.mem.Allocator, capacity: usize) !Requests {
    return Requests.init(a, .{ .protocol = .tcp, .address = "127.0.0.1", .port = 53, .request_capacity = capacity });
}

fn setResponse(requests: *Requests, id: u16, question: u8) !void {
    const head = requests.inflight.head.?;
    head.response = try requests.objects.allocator.dupe(u8, &answer);
    std.mem.writeInt(u16, head.response.?[0..2], id, .big);
    head.response.?[13] = question;
    head.response_len_read = 2;
    head.response_off = head.response.?.len;
}

test "framed storage: one owner can use all shared slots and pending cancel preserves FIFO" {
    const a = std.testing.allocator;
    const objects = try Storage.create(a, 4);
    defer objects.destroy();
    var one = try Requests.init(a, .{ .protocol = .tcp, .address = "unit", .port = 53, .request_objects = objects });
    defer one.deinit();
    var two = try Requests.init(a, .{ .protocol = .dot, .address = "unit", .port = 853, .request_objects = objects });
    defer two.deinit();
    for (1..5) |token| try one.enqueue(token, &query, 1000);
    try std.testing.expectError(error.UpstreamBusy, two.enqueue(1, &query, 1000));
    one.cancel(2);
    try std.testing.expectEqual(3, one.pending.len);
    try std.testing.expectEqual(1, one.pending.head.?.token);
    try std.testing.expectEqual(3, one.pending.head.?.pending_link.next.?.token);
    try std.testing.expectEqual(4, one.pending.tail.?.token);
    try two.enqueue(1, &query, 1000);
    one.failAll(error.ConnectionClosed);
    try std.testing.expectEqual(3, one.completed.len);
    try std.testing.expectEqual(4, objects.used);
    try std.testing.expectError(error.UpstreamBusy, two.enqueue(2, &query, 1000));
    one.cancel(1);
    try std.testing.expectEqual(3, one.completed.len);
    var out: std.ArrayList(dns.async_driver.QueryResponse) = .empty;
    defer out.deinit(a);
    var failing = std.testing.FailingAllocator.init(a, .{ .fail_index = 0 });
    try std.testing.expectError(error.OutOfMemory, one.drain(failing.allocator(), &out));
    try std.testing.expectEqual(3, one.completed.len);
    try std.testing.expectEqual(4, objects.used);
    try one.drain(a, &out);
    try std.testing.expectEqual(1, objects.used);
    try std.testing.expectEqual(1, out.items[0].token);
    try std.testing.expectEqual(3, out.items[1].token);
    try std.testing.expectEqual(4, out.items[2].token);
    try two.enqueue(2, &query, 1000);
}

test "framed storage: handoff and mixed expiry publish without allocation and retain sent cancellation" {
    const a = std.testing.allocator;
    var failing = std.testing.FailingAllocator.init(a, .{});
    var requests = try init(failing.allocator(), 5);
    defer requests.deinit();
    for (1..6) |token| try requests.enqueue(token, &query, if (token == 2) 30 else 10);
    const first = requests.pending.head.?;
    try std.testing.expect(try requests.moveNext());
    try std.testing.expectEqual(first, requests.inflight.head.?);
    try std.testing.expect(try requests.moveNext());
    requests.cancel(2);
    try std.testing.expectEqual(2, requests.inflight.len);
    first.response = try failing.allocator().dupe(u8, "partial");
    failing.fail_index = failing.alloc_index;
    failing.resize_fail_index = failing.resize_index;
    requests.cancel(4);
    try std.testing.expect(requests.expire(10));
    requests.failAll(error.Timeout);
    try std.testing.expectEqual(0, requests.pending.len);
    try std.testing.expectEqual(0, requests.inflight.len);
    try std.testing.expectEqual(3, requests.completed.len);
    try std.testing.expectEqual(3, requests.objects.used);
    try std.testing.expect(requests.nextDeadline() == null);
    try std.testing.expectEqual(error.Timeout, requests.completed.head.?.completion.err.?);
    try std.testing.expect(!failing.has_induced_failure);
}

test "framed storage: mixed pending expiry leaves unexpired requests and can cancel after handoff" {
    const a = std.testing.allocator;
    var requests = try init(a, 5);
    defer requests.deinit();
    for (0..5) |token| try requests.enqueue(token, &query, if (token == 2) 1000 else 10);
    requests.cancel(0);
    try std.testing.expect(!requests.expire(20));
    try std.testing.expectEqual(1, requests.pending.len);
    try std.testing.expectEqual(2, requests.pending.head.?.token);
    try std.testing.expectEqual(3, requests.completed.len);
    try std.testing.expectEqual(@as(?u64, 1000), requests.nextDeadline());
    try std.testing.expect(try requests.moveNext());
    requests.cancel(2);
    try std.testing.expectEqual(@as(?u64, 1000), requests.nextDeadline());
    try std.testing.expect(requests.expire(1000));
    requests.failAll(error.Timeout);
    try std.testing.expectEqual(3, requests.completed.len);
}

test "framed storage: duplicate DNS ids and wrapped tokens match out of order and transfer one body" {
    const a = std.testing.allocator;
    for ([_]bool{ false, true }) |cancel| {
        var requests = try init(a, 2);
        defer requests.deinit();
        try requests.enqueue(0x4444, &query, 1000);
        try requests.enqueue(0xffff_ffff_ffff_4444, &query, 2000);
        try std.testing.expect(try requests.moveNext());
        try std.testing.expect(try requests.moveNext());
        const first = requests.inflight.head.?;
        const second = requests.inflight.tail.?;
        try std.testing.expectEqual(0x4444, first.upstream_id);
        try std.testing.expectEqual(0x4445, second.upstream_id);
        if (cancel) requests.cancel(second.token);
        try setResponse(&requests, second.upstream_id, 'a');
        const body = first.response.?;
        try requests.completeResponse();
        try std.testing.expectEqual(first, requests.inflight.head.?);
        try std.testing.expect(first.response == null);
        try std.testing.expectEqual(0, first.response_len_read);
        try std.testing.expectEqual(0, first.response_off);
        try std.testing.expectEqual(@as(?u64, 1000), requests.nextDeadline());
        try std.testing.expectEqual(@as(usize, if (cancel) 0 else 1), requests.completed.len);
        if (!cancel) {
            var out: std.ArrayList(dns.async_driver.QueryResponse) = .empty;
            defer out.deinit(a);
            try requests.drain(a, &out);
            defer out.items[0].body.deinit();
            try std.testing.expectEqual(0xffff_ffff_ffff_4444, out.items[0].token);
            try std.testing.expectEqual(body.ptr, out.items[0].body.slice().ptr);
            try std.testing.expectEqual(0x4444, std.mem.readInt(u16, out.items[0].body.slice()[0..2], .big));
            try std.testing.expectEqual(0x4444, out.items[0].validated.?.expectation.id);
        }
    }
}

test "framed storage: invalid upstream id or question preserves all pipeline ownership" {
    const a = std.testing.allocator;
    for ([_]bool{ false, true }) |wrong_id| {
        var requests = try init(a, 2);
        defer requests.deinit();
        try requests.enqueue(7, &query, 1000);
        try requests.enqueue(8, &query, 1000);
        try std.testing.expect(try requests.moveNext());
        try std.testing.expect(try requests.moveNext());
        try setResponse(&requests, if (wrong_id) 99 else 7, if (wrong_id) 'a' else 'b');
        try std.testing.expectError(error.InvalidUpstreamResponse, requests.completeResponse());
        try std.testing.expectEqual(2, requests.inflight.len);
        try std.testing.expectEqual(0, requests.completed.len);
        try std.testing.expect(requests.inflight.head.?.response != null);
    }
}

test "framed storage: valid response publishes without allocation and survives output allocation failure" {
    const a = std.testing.allocator;
    var failing = std.testing.FailingAllocator.init(a, .{});
    var requests = try init(failing.allocator(), 1);
    defer requests.deinit();
    try requests.enqueue(81, &query, 1000);
    try std.testing.expect(try requests.moveNext());
    try setResponse(&requests, 81, 'a');
    failing.fail_index = failing.alloc_index;
    failing.resize_fail_index = failing.resize_index;
    try requests.completeResponse();
    try std.testing.expectEqual(0, requests.inflight.len);
    var out: std.ArrayList(dns.async_driver.QueryResponse) = .empty;
    defer out.deinit(a);
    try std.testing.expectError(error.OutOfMemory, requests.drain(failing.allocator(), &out));
    try std.testing.expectEqual(1, requests.completed.len);
    try requests.drain(a, &out);
    defer out.items[0].body.deinit();
    try std.testing.expectEqual(0, requests.objects.used);
    try std.testing.expectEqualSlices(u8, &answer, out.items[0].body.slice());
}

fn allocationFailures(a: std.mem.Allocator) !void {
    var requests = try init(a, 1);
    defer requests.deinit();
    const owned = try a.dupe(u8, &query);
    requests.enqueueOwned(1, owned, 1000) catch |err| {
        a.free(owned);
        try std.testing.expectEqual(0, requests.objects.used);
        return err;
    };
    try std.testing.expect(try requests.moveNext());
    requests.failAll(error.ConnectionClosed);
}

test "framed storage: construction and owned payload failure return every slot and preserve caller ownership" {
    try std.testing.checkAllAllocationFailures(std.testing.allocator, allocationFailures, .{});
}

test "framed drivers: standalone storage is explicit and completed requests are runnable work" {
    const a = std.testing.allocator;
    inline for (.{ dns.tcp.TcpAsyncDriver, dns.dot.DotAsyncDriver }) |Driver| {
        const config: dns.protocol.ProtocolConfig = .{ .protocol = if (Driver == dns.tcp.TcpAsyncDriver) .tcp else .dot, .address = "127.0.0.1", .port = 53, .tls_config = .{} };
        try std.testing.expectError(error.InvalidCapacity, Driver.init(a, config));
        var configured = config;
        configured.request_capacity = 1;
        const driver = try Driver.init(a, configured);
        defer driver.asDriver().deinit();
        try driver.requests.enqueue(1, &query, 1000);
        driver.requests.failAll(error.ConnectionClosed);
        try std.testing.expect(driver.asDriver().hasWork());
        var out: std.ArrayList(dns.async_driver.QueryResponse) = .empty;
        defer out.deinit(a);
        try driver.requests.drain(a, &out);
        try std.testing.expect(!driver.asDriver().hasWork());
    }
}

test "framed storage: borrowed storage owns buffers while owned submissions use the driver allocator" {
    const a = std.testing.allocator;
    var pool_allocator = std.testing.FailingAllocator.init(a, .{});
    {
        const objects = try Storage.create(pool_allocator.allocator(), 2);
        defer objects.destroy();
        {
            var requests = try Requests.init(a, .{ .protocol = .tcp, .address = "unit", .port = 53, .request_objects = objects });
            defer requests.deinit();
            const owned = try a.dupe(u8, &query);
            requests.enqueueOwned(1, owned, 1000) catch |err| {
                a.free(owned);
                return err;
            };
            try std.testing.expect(try requests.moveNext());
            try setResponse(&requests, 1, 'a');
            try requests.completeResponse();
            var out: std.ArrayList(dns.async_driver.QueryResponse) = .empty;
            defer out.deinit(a);
            try requests.drain(a, &out);
            defer out.items[0].body.deinit();
            try requests.enqueue(2, &query, 1000);
        }
    }
    try std.testing.expectEqual(pool_allocator.allocated_bytes, pool_allocator.freed_bytes);
}
