// Shared protocol objects bound skew, cross-protocol reuse and QUIC borrowing independently from handle completion.
const std = @import("std");
const dns = @import("wizdns").internals.outbound.dns_client;
const Storage = dns.request_objects.Storage;
const kinds = .{ .doh1, .doh2, .doh3, .doq };

fn prepare(comptime kind: dns.request_objects.Kind, value: anytype, a: std.mem.Allocator) !void {
    switch (kind) {
        .dns_stream => value.framed_query = try dns.framed_dns.allocQuery(a, &.{ 0x12, 0x34 }),
        .doh1 => try value.prepare(a, &.{ 0x12, 0x34 }, 0x1234, "POST /dns-query\r\nContent-Length: "),
        .doh2 => try value.prepare(a, &.{ 0x12, 0x34 }, 1000, 0x1234, 4096),
        .doh3 => try value.prepare("owner.example", "/dns-query", &.{ 0x12, 0x34 }, 0x1234, 1000),
        .doq => try value.prepare(&.{ 0x12, 0x34 }, 1000),
    }
}

test "shared request objects: every protocol can borrow all slots and change the slot kind after release" {
    const a = std.testing.allocator;
    var failing = std.testing.FailingAllocator.init(a, .{});
    const storage = try Storage.create(failing.allocator(), 1);
    defer storage.destroy();
    inline for (kinds) |kind| {
        const value = try storage.acquire(kind);
        try prepare(kind, value, failing.allocator());
        value.token = 7;
        storage.release(kind, value);
        failing.fail_index = failing.alloc_index;
        failing.resize_fail_index = failing.resize_index;
        const reused = try storage.acquire(kind);
        try std.testing.expect(value == reused);
        try std.testing.expectEqual(0, reused.token);
        inline for (kinds) |blocked| try std.testing.expectError(error.UpstreamBusy, storage.acquire(blocked));
        storage.release(kind, reused);
        try std.testing.expect(!failing.has_induced_failure);
        failing.fail_index = std.math.maxInt(usize);
        failing.resize_fail_index = std.math.maxInt(usize);
    }
    try std.testing.expectEqual(0, storage.used);
}

const Concurrent = struct {
    storage: *Storage,
    failed: std.atomic.Value(bool) = .init(false),
    fn run(self: *@This(), comptime kind: dns.request_objects.Kind) void {
        var owner: u8 = 0;
        for (0..1000) |round| {
            const first = self.storage.acquire(kind) catch {
                self.failed.store(true, .release);
                return;
            };
            defer self.storage.release(kind, first);
            const second = self.storage.acquire(kind) catch {
                self.failed.store(true, .release);
                return;
            };
            defer self.storage.release(kind, second);
            first.token = round + 1;
            second.token = round + 2;
            if (first == second or first.token != round + 1 or second.token != round + 2) self.failed.store(true, .release);
            if (kind == .doh2 or kind == .doh3) {
                self.storage.bindObject(&owner, 0, first);
                defer self.storage.unbindObject(&owner, 0);
                self.storage.bindObject(&owner, 4, second);
                defer self.storage.unbindObject(&owner, 4);
                if (self.storage.getObject(kind, &owner, 0) != first or self.storage.getObject(kind, &owner, 4) != second) self.failed.store(true, .release);
            }
        }
    }
};

test "shared request objects: concurrent owners change protocols without allocating or sharing leased records" {
    var failing = std.testing.FailingAllocator.init(std.testing.allocator, .{});
    const storage = try Storage.create(failing.allocator(), 8);
    defer storage.destroy();
    failing.fail_index = failing.alloc_index;
    failing.resize_fail_index = failing.resize_index;
    var state: Concurrent = .{ .storage = storage };
    var threads: [4]std.Thread = undefined;
    var started: usize = 0;
    defer for (threads[0..started]) |thread| thread.join();
    inline for (kinds) |kind| {
        const Worker = struct {
            fn run(shared: *Concurrent) void {
                shared.run(kind);
            }
        };
        threads[started] = try std.Thread.spawn(.{}, Worker.run, .{&state});
        started += 1;
    }
    for (threads) |thread| thread.join();
    started = 0;
    try std.testing.expect(!state.failed.load(.acquire));
    try std.testing.expectEqual(0, storage.used);
    try std.testing.expect(!failing.has_induced_failure);
}

test "shared stream index: owner reset preserves another protocol with the same stream id" {
    const a = std.testing.allocator;
    var failing = std.testing.FailingAllocator.init(a, .{});
    const objects = try Storage.create(failing.allocator(), 2);
    defer objects.destroy();
    var first = try dns.doh2_client.DohClient.init(std.testing.io, a, .{ .protocol = .doh2, .address = "127.0.0.1", .port = 443, .tls_config = .{}, .request_objects = objects });
    defer first.deinit();
    var second = try dns.doh3_client.Doh3Client.init(std.testing.io, a, .{ .protocol = .doh3, .address = "127.0.0.1", .port = 443, .tls_config = .{}, .request_objects = objects });
    defer second.deinit();
    const one = try objects.acquire(.doh2);
    first.leased_streams += 1;
    one.active = true;
    one.stream_id = 1;
    first.active_streams.push(one);
    const two = try objects.acquire(.doh3);
    second.leased_streams += 1;
    two.active = true;
    two.stream_id = 1;
    second.active_streams.push(two);
    failing.fail_index = failing.alloc_index;
    failing.resize_fail_index = failing.resize_index;
    objects.bindObject(&first, 1, one);
    objects.bindObject(&second, 1, two);
    try std.testing.expectEqual(one, first.findActiveStreamById(1).?);
    try std.testing.expectEqual(two, second.findActiveStreamById(1).?);
    try std.testing.expectError(error.UpstreamBusy, objects.acquire(.doh3));
    first.reset();
    try std.testing.expect(first.findActiveStreamById(1) == null);
    try std.testing.expectEqual(two, second.findActiveStreamById(1).?);
    const replacement = try objects.acquire(.doh2);
    first.leased_streams += 1;
    replacement.active = true;
    replacement.stream_id = 1;
    first.active_streams.push(replacement);
    objects.bindObject(&first, 1, replacement);
    second.reset();
    try std.testing.expect(second.findActiveStreamById(1) == null);
    try std.testing.expectEqual(replacement, first.findActiveStreamById(1).?);
    first.reset();
    try std.testing.expectEqual(0, objects.index.count());
    try std.testing.expectEqual(0, objects.used);
    try std.testing.expect(!failing.has_induced_failure);
}

test "shared request objects: creation and buffer preparation failures return every slot" {
    const Check = struct {
        fn run(a: std.mem.Allocator) !void {
            const storage = try Storage.create(a, 1);
            defer storage.destroy();
            inline for (kinds) |kind| {
                const value = try storage.acquire(kind);
                defer storage.discard(kind, value);
                try prepare(kind, value, a);
                try value.response_data.appendSlice(a, "response");
            }
        }
    };
    try std.testing.checkAllAllocationFailures(std.testing.allocator, Check.run, .{});
}

fn retainedQuic(comptime Driver: type, comptime kind: dns.request_objects.Kind) !void {
    const a = std.testing.allocator;
    const objects = try Storage.create(a, 2);
    defer objects.destroy();
    var records = try dns.async_request_tracker.Records(dns.async_request_tracker.Record).Storage.init(a, 2);
    defer records.deinit();
    const first = try Driver.init(std.testing.io, a, .{ .protocol = if (kind == .doh3) .doh3 else .doq, .address = "127.0.0.1", .port = 443, .tls_config = .{}, .request_objects = objects, .request_storage = &records });
    var live = true;
    defer if (live) first.asDriver().deinit();
    const second = try dns.doh2_driver.DohAsyncDriver.init(std.testing.io, a, .{ .protocol = .doh2, .address = "127.0.0.1", .port = 443, .tls_config = .{}, .request_objects = objects, .request_storage = &records });
    defer second.asDriver().deinit();
    const Client = @TypeOf(first.client);
    const Context = struct {
        pub const StreamContext = Client.AsyncHandle;
        pub const AsyncPollResult = Client.AsyncPollResult;
        pub const ReadyResult = Client.ReadyResult;
    };
    const State = if (kind == .doh3) dns.doh3_stream_state.Handler(Context) else dns.doq_stream_state.Handler(Context);
    const Flow = if (kind == .doh3) dns.doh3_stream_flow.Handler(Client) else dns.doq_stream_flow.Handler(Client);
    for (0..2) |index| {
        const ctx = try State.acquire(&first.client);
        try prepare(kind, ctx, a);
        ctx.token = index + 1;
        ctx.stream_id = @intCast(index * 4);
        ctx.active = true;
        ctx.response_complete = true;
        ctx.reaped = true;
        if (kind == .doh3) ctx.http_status = 200;
        try ctx.response_data.appendSlice(a, &.{ 0, 0, 0x81, 0x80 });
        first.client.active_streams.push(ctx);
        if (kind == .doh3) first.client.objects.bindObject(&first.client, ctx.stream_id, ctx);
        first.client.ready_streams.push(ctx);
        const record = try first.requests.reserve();
        dns.async_request_tracker.registerReserved(first, record, .{ .token = ctx.token, .handle = ctx });
    }
    var out: std.ArrayList(dns.async_driver.QueryResponse) = .empty;
    defer {
        for (out.items) |*response| response.body.deinit();
        out.deinit(a);
    }
    try first.drainReady(0, a, &out);
    try std.testing.expectEqual(2, out.items.len);
    try std.testing.expectEqual(0, records.index.count());
    try std.testing.expectEqual(2, objects.used);
    var owned: dns.async_driver.OwnedQueryRequest = .{ .token = 3, .request_id = "BORROWED".*, .dns_query = try a.dupe(u8, &.{ 0x12, 0x34 }), .deadline_ns = std.math.maxInt(u64) };
    defer a.free(owned.dns_query);
    try std.testing.expectError(error.UpstreamBusy, second.asDriver().submitOwned(&owned, a));
    try std.testing.expectEqualSlices(u8, &.{ 0x12, 0x34 }, owned.dns_query);
    try std.testing.expectEqual(0, second.requests.count);
    const ctx = first.client.active_streams.head.?;
    try std.testing.expect(ctx.response_consumed);
    try std.testing.expect(ctx.acknowledgeRequest(ctx.request_data.len));
    first.client.noteStreamChanged(ctx);
    _ = try Flow.processChangedStreams(&first.client);
    try std.testing.expectEqual(1, objects.used);
    try second.asDriver().submitOwned(&owned, a);
    try std.testing.expectEqual(0, owned.dns_query.len);
    try std.testing.expectEqual(2, objects.used);
    first.asDriver().deinit();
    live = false;
    try std.testing.expectEqual(1, objects.used);
    try std.testing.expectEqual(1, second.requests.count);
}

test "shared request objects: delivered QUIC responses keep slots until ACK or owner close and block other protocols" {
    try retainedQuic(dns.doh3_driver.Doh3AsyncDriver, .doh3);
    try retainedQuic(dns.doq_driver.DoqAsyncDriver, .doq);
}

test "shared request objects: a warm DoQ driver reuses framed request storage without allocation" {
    var failing = std.testing.FailingAllocator.init(std.testing.allocator, .{});
    const a = failing.allocator();
    const driver = try dns.doq_driver.DoqAsyncDriver.init(std.testing.io, a, .{ .protocol = .doq, .address = "127.0.0.1", .port = 853, .tls_config = .{}, .request_capacity = 2 });
    defer driver.asDriver().deinit();
    const query = [_]u8{ 0x12, 0x34, 1 };
    try driver.asDriver().submit(.{ .token = 1, .request_id = "FRAMED01".*, .dns_query = &query, .deadline_ns = std.math.maxInt(u64) }, a);
    const ctx = driver.client.pending_streams.head.?;
    const frame = ctx.request_data.ptr;
    driver.client.schedule.clear();
    while (driver.client.pending_streams.pop() != null) {}
    ctx.failed = error.ConnectionClosed;
    ctx.reaped = true;
    driver.client.ready_streams.push(ctx);
    var out: std.ArrayList(dns.async_driver.QueryResponse) = .empty;
    defer out.deinit(a);
    try driver.drainReady(0, a, &out);
    try std.testing.expectEqual(1, out.items.len);
    try std.testing.expectEqual(0, driver.client.objects.used);
    failing.fail_index = failing.alloc_index;
    failing.resize_fail_index = failing.resize_index;
    try driver.asDriver().submit(.{ .token = 2, .request_id = "FRAMED02".*, .dns_query = &query, .deadline_ns = std.math.maxInt(u64) }, a);
    const reused = driver.client.pending_streams.head.?;
    try std.testing.expect(reused == ctx);
    try std.testing.expectEqual(frame, reused.request_data.ptr);
    try std.testing.expectEqualSlices(u8, &.{ 0, 3, 0, 0, 1 }, reused.request_data);
    try std.testing.expectEqual(0x1234, reused.original_dns_id);
    try std.testing.expect(!failing.has_induced_failure);
}
