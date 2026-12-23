// Completion indices follow stable protocol objects without allocation and preserve response ownership on output failure.
const std = @import("std");
const dns = @import("wizdns").internals.outbound.dns_client;

const protocols = .{
    .{ dns.doh1_driver.Doh1AsyncDriver, .doh1 },
    .{ dns.doh2_driver.DohAsyncDriver, .doh2 },
    .{ dns.doh3_driver.Doh3AsyncDriver, .doh3 },
    .{ dns.doq_driver.DoqAsyncDriver, .doq },
};

test "ready delivery: full shared storage transfers between owner indices without allocating or retaining links" {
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
        var first: dns.ready_queue.Queue(Context) = .{};
        var second: dns.ready_queue.Queue(Context) = .{};
        try std.testing.expect(first.pop() == null);
        failing.fail_index = failing.alloc_index;
        failing.resize_fail_index = failing.resize_index;
        for (0..257) |index| {
            const ctx = try storage.acquire(kind);
            ctx.token = index;
            first.push(ctx);
        }
        try std.testing.expectEqual(257, first.len);
        var remaining: usize = 257;
        while (first.pop()) |ctx| {
            remaining -= 1;
            try std.testing.expectEqual(remaining, ctx.token);
            try std.testing.expect(ctx.ready_next == null);
            second.push(ctx);
        }
        try std.testing.expectEqual(0, first.len);
        for (0..257) |index| {
            const ctx = second.pop().?;
            try std.testing.expectEqual(index, ctx.token);
            try std.testing.expect(ctx.ready_next == null);
            storage.discard(kind, ctx);
        }
        try std.testing.expectEqual(0, second.len);
        try std.testing.expect(second.head == null);
        try std.testing.expectEqual(0, storage.used);
        try std.testing.expect(!failing.has_induced_failure);
    }
}

test "ready delivery: protocol publication is infallible while body copy failure preserves the protocol completion contract" {
    const a = std.testing.allocator;
    inline for (protocols) |entry| {
        const driver = try entry[0].init(std.testing.io, a, .{ .protocol = entry[1], .address = "127.0.0.1", .port = 443, .tls_config = .{}, .request_capacity = 2 });
        defer driver.asDriver().deinit();
        const client = &driver.client;
        const Context = @TypeOf(client.*);
        const ctx = if (entry[1] == .doh1) try client.submitAsync(&.{ 0x12, 0x34 }) else try client.submitAsync(&.{ 0x12, 0x34 }, std.math.maxInt(u64));
        ctx.token = 7;
        ctx.response_complete = true;
        try ctx.response_data.appendSlice(a, &.{ 0, 0, 0x81, 0x80 });
        const State = if (entry[1] == .doh1) dns.doh1_request_pool else blk: {
            const Types = struct {
                pub const StreamContext = Context.AsyncHandle;
                pub const AsyncPollResult = Context.AsyncPollResult;
                pub const ReadyResult = Context.ReadyResult;
            };
            break :blk switch (entry[1]) {
                .doh2 => dns.doh2_stream_state.Handler(Types),
                .doh3 => dns.quic_stream_state.Handler(.doh3, Types),
                .doq => dns.quic_stream_state.Handler(.doq, Types),
                else => unreachable,
            };
        };
        if (entry[1] == .doh1) {
            while (client.pending_requests.pop() != null) {}
            ctx.status_code = 200;
            ctx.body_mode = .content_length;
            ctx.body_len = 4;
        } else {
            while (client.pending_streams.pop() != null) {}
            client.schedule.clear();
            if (entry[1] != .doq) ctx.http_status = 200;
        }
        var owner_failure = std.testing.FailingAllocator.init(a, .{ .fail_index = 0, .resize_fail_index = 0 });
        client.allocator = owner_failure.allocator();
        defer client.allocator = a;
        State.markReady(client, ctx);
        State.markReady(client, ctx);
        try std.testing.expectEqual(1, client.readyCount());
        try std.testing.expect(!owner_failure.has_induced_failure);
        var output_failure = std.testing.FailingAllocator.init(a, .{ .fail_index = 0 });
        if (entry[1] == .doh1) {
            const result = (try client.takeReadyResult(output_failure.allocator())).?;
            try std.testing.expectEqual(7, result.token);
            try std.testing.expectEqual(error.OutOfMemory, result.result.failed);
        } else {
            try std.testing.expectError(error.OutOfMemory, client.takeReadyResult(output_failure.allocator()));
            try std.testing.expectEqual(1, client.readyCount());
            try std.testing.expect(client.ready_streams.head == ctx);
            try std.testing.expectEqual(1, client.objects.used);
            try std.testing.expectEqualSlices(u8, &.{ 0, 0, 0x81, 0x80 }, ctx.response_data.items);
            const result = (try client.takeReadyResult(a)).?;
            defer a.free(result.result.ready);
            try std.testing.expectEqual(7, result.token);
            try std.testing.expectEqualSlices(u8, &.{ 0x12, 0x34, 0x81, 0x80 }, result.result.ready);
        }
        try std.testing.expectEqual(0, client.readyCount());
        try std.testing.expectEqual(0, client.objects.used);
        try std.testing.expect((try client.takeReadyResult(a)) == null);
    }
}
