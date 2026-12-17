// QUIC stream reuse preserves completion, deadline and request ownership.

const std = @import("std");
const dns = @import("wizdns").internals.outbound.dns_client;

const H3Driver = dns.doh3_driver.Doh3AsyncDriver;
const DoqDriver = dns.doq_driver.DoqAsyncDriver;
const Terminal = enum { response, cancel, timeout, connection_failure };
const Reclaim = enum { ack_before_delivery, ack_after_delivery, close_after_delivery };

fn stateFor(comptime Client: type, comptime h3: bool) type {
    const Context = struct {
        pub const StreamContext = Client.AsyncHandle;
        pub const AsyncPollResult = Client.AsyncPollResult;
        pub const ReadyResult = Client.ReadyResult;
    };
    return if (h3) dns.doh3_stream_state.Handler(Context) else dns.doq_stream_state.Handler(Context);
}

fn reuseSequence(comptime Driver: type, owned: bool, terminal: Terminal, reclaim: Reclaim) !void {
    const allocator = std.testing.allocator;
    const h3 = Driver == H3Driver;
    const driver = try Driver.init(std.testing.io, allocator, .{
        .protocol = if (h3) .doh3 else .doq,
        .request_capacity = 8,
        .address = "127.0.0.1",
        .port = 443,
    });
    defer driver.asDriver().deinit();
    const client = &driver.client;
    const Client = @TypeOf(client.*);
    const State = stateFor(Client, h3);
    const Flow = if (h3) dns.doh3_stream_flow.Handler(Client) else dns.doq_stream_flow.Handler(Client);
    var results: std.ArrayList(dns.async_driver.QueryResponse) = .empty;
    defer {
        for (results.items) |*result| result.body.deinit();
        results.deinit(allocator);
    }

    var first: ?*Client.AsyncHandle = null;
    for (0..3) |round| {
        try std.testing.expectEqual(0, client.leased_streams);
        const ctx = try State.acquire(client);
        try std.testing.expectEqual(1, client.leased_streams);
        if (first) |previous| try std.testing.expectEqual(previous, ctx) else first = ctx;
        if (h3) {
            if (owned) {
                const query = try allocator.dupe(u8, &.{ 0x12, 0x34, 1 });
                try ctx.prepareOwned(client.authority, client.path, query, 0x1234, 1000);
            } else try ctx.prepare(client.authority, client.path, &.{ 0x12, 0x34, 1 }, 0x1234, 1000);
        } else {
            if (owned) {
                const query = try allocator.dupe(u8, &.{ 0x12, 0x34, 1 });
                defer allocator.free(query);
                try ctx.prepare(query, 1000);
            } else try ctx.prepare(&.{ 0x12, 0x34, 1 }, 1000);
        }
        ctx.token = round + 1;
        ctx.stream_id = @intCast(round * 4);
        ctx.active = true;
        client.active_streams.push(ctx);
        if (h3) client.objects.bindObject(client, ctx.stream_id, ctx);
        client.schedule.add(ctx);
        const record_ctx_token = try driver.requests.reserve();
        dns.async_request_tracker.registerReserved(driver, record_ctx_token, .{ .token = ctx.token, .handle = ctx });

        const event: Terminal = if (round == 1) terminal else .response;
        switch (event) {
            .response => {
                if (h3) ctx.http_status = 200;
                ctx.response_complete = true;
                try ctx.response_data.appendSlice(allocator, &.{ 0, 0, 0x81, 0x80 });
                if (reclaim == .ack_before_delivery) try std.testing.expect(ctx.acknowledgeRequest(ctx.request_data.len));
                client.noteStreamChanged(ctx);
            },
            .cancel => driver.asDriver().cancel(ctx.token),
            .timeout => client.schedule.expire(client, 1000),
            .connection_failure => State.failAll(client, error.ConnectionIdle),
        }
        _ = try Flow.processChangedStreams(client);
        try std.testing.expect(client.schedule.nextDeadline() == null);
        try std.testing.expectEqual(@as(usize, 1), client.readyCount());
        try driver.drainReady(0, allocator, &results);
        try std.testing.expectEqual(@as(usize, 1), results.items.len);
        try std.testing.expectEqual(round + 1, results.items[0].token);
        if (event == .response) {
            try std.testing.expect(results.items[0].err == null);
            try std.testing.expectEqualSlices(u8, &.{ 0x12, 0x34, 0x81, 0x80 }, results.items[0].body.slice());
        } else try std.testing.expectEqual(if (event == .connection_failure) error.ConnectionIdle else error.Timeout, results.items[0].err.?);
        results.items[0].body.deinit();
        results.clearRetainingCapacity();
        try std.testing.expectEqual(@as(usize, 0), driver.requests.count);
        try std.testing.expectEqual(@as(usize, 0), driver.requests.storage.index.count());

        if (event == .response and reclaim != .ack_before_delivery) {
            try std.testing.expectEqual(1, client.leased_streams);
            try std.testing.expect(ctx.response_consumed);
            try std.testing.expectEqual(@as(usize, 1), client.active_streams.len);
            if (reclaim == .ack_after_delivery) {
                try std.testing.expect(ctx.acknowledgeRequest(ctx.request_data.len));
            } else ctx.stream_closed = true;
            client.noteStreamChanged(ctx);
            _ = try Flow.processChangedStreams(client);
        }
        try std.testing.expectEqual(@as(usize, 0), client.active_streams.len);
        try std.testing.expectEqual(@as(usize, 0), client.readyCount());
        try std.testing.expectEqual(0, client.leased_streams);
        try std.testing.expectEqual(0, client.objects.used);
        if (h3) try std.testing.expectEqual(@as(usize, 0), client.objects.index.count());
        try std.testing.expect(client.schedule.pop() == null);
        try std.testing.expect(!ctx.deadline_link.queued);
        try std.testing.expect(!ctx.active);
        try std.testing.expect(!ctx.response_consumed);
        try std.testing.expect(!ctx.change_queued);
        try std.testing.expect(ctx.changed_next == null);
        try driver.drainReady(0, allocator, &results);
        try std.testing.expectEqual(@as(usize, 0), results.items.len);
    }
}

test "QUIC stream reuse: successive requests preserve results across ACK close cancellation timeout and connection failure" {
    inline for (.{ H3Driver, DoqDriver }) |Driver| {
        for ([_]bool{ false, true }) |owned| {
            for (std.enums.values(Terminal)) |terminal| {
                for (std.enums.values(Reclaim)) |reclaim| try reuseSequence(Driver, owned, terminal, reclaim);
            }
        }
    }
}
