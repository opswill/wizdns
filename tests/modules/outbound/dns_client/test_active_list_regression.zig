// Active ownership stays in shared stable records while callback eligibility and pending membership remain independent.
const std = @import("std");
const dns = @import("wizdns").internals.outbound.dns_client;

const protocols = .{
    .{ dns.doh2_driver.DohAsyncDriver, .doh2 },
    .{ dns.doh3_driver.Doh3AsyncDriver, .doh3 },
    .{ dns.doq_driver.DoqAsyncDriver, .doq },
};

test "active list: full shared storage hands off pending records and removes any active position without allocation" {
    inline for (.{ .doh2, .doh3, .doq }) |kind| {
        var failing = std.testing.FailingAllocator.init(std.testing.allocator, .{});
        const storage = try dns.request_objects.Storage.create(failing.allocator(), 257);
        defer storage.destroy();
        const Context = switch (kind) {
            .doh2 => dns.doh2_stream.StreamContext,
            .doh3 => dns.doh3_stream.StreamContext,
            .doq => dns.doq_stream.StreamContext,
            else => unreachable,
        };
        var pending: @import("wizdns").runtime.intrusive_list.List(Context, "pending_link") = .{};
        var active: @import("wizdns").runtime.intrusive_list.List(Context, "active_link") = .{};
        var values: [257]*Context = undefined;
        failing.fail_index = failing.alloc_index;
        failing.resize_fail_index = failing.resize_index;
        for (&values, 0..) |*value, index| {
            value.* = try storage.acquire(kind);
            value.*.token = index;
            pending.push(value.*);
        }
        while (pending.head) |value| {
            value.active = true;
            active.push(value);
            try std.testing.expect(pending.head == value);
            _ = pending.pop();
        }
        try std.testing.expectEqual(257, active.len);
        for ([_]usize{ 0, 128, 256 }) |index| {
            const value = values[index];
            value.active = false;
            active.remove(value);
            try std.testing.expect(value.active_link.prev == null and value.active_link.next == null);
            pending.push(value);
        }
        try std.testing.expectEqual(254, active.len);
        try std.testing.expectEqual(1, active.head.?.token);
        try std.testing.expectEqual(255, active.tail.?.token);
        for (0..257) |index| {
            if (index == 0 or index == 128 or index == 256) continue;
            const value = active.pop().?;
            try std.testing.expectEqual(index, value.token);
            value.active = false;
            storage.discard(kind, value);
        }
        for ([_]usize{ 0, 128, 256 }) |index| {
            const value = pending.pop().?;
            try std.testing.expectEqual(index, value.token);
            storage.discard(kind, value);
        }
        try std.testing.expect(active.head == null and active.tail == null and active.len == 0);
        try std.testing.expect(pending.head == null and pending.tail == null and pending.len == 0);
        try std.testing.expectEqual(0, storage.used);
        try std.testing.expect(!failing.has_induced_failure);
    }
}

test "active list: callback revocation keeps cleanup ownership until terminal consumption" {
    const a = std.testing.allocator;
    inline for (protocols) |entry| {
        const driver = try entry[0].init(std.testing.io, a, .{ .protocol = entry[1], .address = "127.0.0.1", .port = 443, .tls_config = .{}, .request_capacity = 2 });
        defer driver.asDriver().deinit();
        const client = &driver.client;
        const Client = @TypeOf(client.*);
        const Types = struct {
            pub const StreamContext = Client.AsyncHandle;
            pub const AsyncPollResult = Client.AsyncPollResult;
            pub const ReadyResult = Client.ReadyResult;
        };
        const State = switch (entry[1]) {
            .doh2 => dns.doh2_stream_state.Handler(Types),
            .doh3 => dns.quic_stream_state.Handler(.doh3, Types),
            .doq => dns.quic_stream_state.Handler(.doq, Types),
            else => unreachable,
        };
        const value = try State.acquire(client);
        value.token = 7;
        value.stream_id = 0;
        value.active = true;
        client.active_streams.push(value);
        if (entry[1] != .doq) client.objects.bindObject(client, value.stream_id, value);
        value.active = false;
        client.noteStreamChanged(value);
        try std.testing.expect(client.schedule.pop() == null);
        try std.testing.expectEqual(1, client.active_streams.len);
        try std.testing.expectEqual(1, client.objects.used);
        State.failAll(client, error.ConnectionClosed);
        try std.testing.expectEqual(0, client.active_streams.len);
        try std.testing.expectEqual(1, client.readyCount());
        try std.testing.expectEqual(1, client.objects.used);
        const response = (try client.takeReadyResult(a)).?;
        try std.testing.expectEqual(7, response.token);
        try std.testing.expectEqual(error.ConnectionClosed, response.result.failed);
        try std.testing.expectEqual(0, client.objects.used);
        if (entry[1] != .doq) try std.testing.expectEqual(0, client.objects.index.count());
    }
}
