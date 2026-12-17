// Shared driver request storage bounds skew, isolates owners and rolls back reservations.
const std = @import("std");
const dns = @import("wizdns").internals.outbound.dns_client;
const requests = dns.async_request_tracker;

const Owner = struct {
    requests: requests.Records(requests.Record),
    client: struct {
        pub fn cancelAsync(_: @This(), handle: *bool) void {
            handle.* = true;
        }
    } = .{},
};

fn add(owner: *Owner, token: u64, canceled: *bool) !*requests.Record {
    const record = try owner.requests.reserve();
    requests.registerReserved(owner, record, .{ .token = token, .handle = canceled });
    return record;
}

test "shared request storage: skew uses every slot and canceled records stay leased until completion" {
    const a = std.testing.allocator;
    var failing = std.testing.FailingAllocator.init(a, .{});
    var storage = try requests.Records(requests.Record).Storage.init(failing.allocator(), 8);
    defer storage.deinit();
    var first: Owner = .{ .requests = requests.Records(requests.Record).initShared(&storage) };
    defer first.requests.deinit();
    var second: Owner = .{ .requests = requests.Records(requests.Record).initShared(&storage) };
    defer second.requests.deinit();
    failing.fail_index = failing.alloc_index;
    failing.resize_fail_index = failing.resize_index;
    var canceled: [9]bool = @splat(false);
    for (0..8) |i| _ = try add(&first, @intCast(i + 1), &canceled[i]);
    try std.testing.expectEqual(8, first.requests.count);
    try std.testing.expectError(error.UpstreamBusy, second.requests.reserve());
    requests.cancelByToken(&second, 1);
    try std.testing.expect(!canceled[0]);
    requests.cancelByToken(&first, 1);
    try std.testing.expect(canceled[0]);
    try std.testing.expectError(error.UpstreamBusy, second.requests.reserve());
    try std.testing.expect(first.requests.remove(1).?.canceled);
    _ = try add(&second, 1, &canceled[8]);
    requests.cancelByToken(&first, 1);
    try std.testing.expect(!canceled[8]);
    requests.cancelByToken(&second, 1);
    try std.testing.expect(canceled[8]);
    try std.testing.expectEqual(8, storage.index.count());
    try std.testing.expect(!failing.has_induced_failure);
}

test "shared request storage: owner identity and failed submit rollback survive slot reuse" {
    const a = std.testing.allocator;
    var storage = try requests.Records(requests.Record).Storage.init(a, 2);
    defer storage.deinit();
    var first: Owner = .{ .requests = requests.Records(requests.Record).initShared(&storage) };
    var second: Owner = .{ .requests = requests.Records(requests.Record).initShared(&storage) };
    defer second.requests.deinit();
    var canceled = [_]bool{ false, false };
    const reserved = try first.requests.reserve();
    first.requests.releaseReserved(reserved);
    const one = try add(&first, 7, &canceled[0]);
    try std.testing.expect(one == reserved);
    const two = try add(&second, 7, &canceled[1]);
    try std.testing.expect(one != two);
    first.requests.deinit();
    first.requests = requests.Records(requests.Record).initShared(&storage);
    defer first.requests.deinit();
    try std.testing.expect(first.requests.get(7) == null);
    requests.cancelByToken(&first, 7);
    try std.testing.expect(!canceled[1]);
    _ = try add(&first, 7, &canceled[0]);
    try std.testing.expect(second.requests.get(7) == two);
    requests.cancelByToken(&first, 7);
    try std.testing.expect(canceled[0]);
    try std.testing.expect(!canceled[1]);
}

const Concurrent = struct {
    storage: *requests.Records(requests.Record).Storage,
    failed: std.atomic.Value(bool) = .init(false),
    fn run(self: *@This()) void {
        var owner: Owner = .{ .requests = requests.Records(requests.Record).initShared(self.storage) };
        defer owner.requests.deinit();
        var canceled = [_]bool{ false, false, false, false };
        for (0..1000) |_| {
            for (&canceled, 0..) |*flag, i| {
                flag.* = false;
                _ = add(&owner, @intCast(i + 1), flag) catch {
                    self.failed.store(true, .release);
                    return;
                };
            }
            requests.cancelByToken(&owner, 2);
            for (0..4) |i| {
                const record = owner.requests.remove(@intCast(i + 1)) orelse {
                    self.failed.store(true, .release);
                    return;
                };
                if (record.canceled != (i == 1) or canceled[i] != (i == 1)) self.failed.store(true, .release);
            }
        }
    }
};

test "shared request storage: concurrent owners use equal tokens without allocation or cross cancellation" {
    var failing = std.testing.FailingAllocator.init(std.testing.allocator, .{});
    var storage = try requests.Records(requests.Record).Storage.init(failing.allocator(), 16);
    defer storage.deinit();
    failing.fail_index = failing.alloc_index;
    failing.resize_fail_index = failing.resize_index;
    var state: Concurrent = .{ .storage = &storage };
    var threads: [4]std.Thread = undefined;
    var started: usize = 0;
    defer for (threads[0..started]) |thread| thread.join();
    while (started < threads.len) : (started += 1) threads[started] = try std.Thread.spawn(.{}, Concurrent.run, .{&state});
    for (&threads) |thread| thread.join();
    started = 0;
    try std.testing.expect(!state.failed.load(.acquire));
    try std.testing.expectEqual(0, storage.index.count());
    try std.testing.expect(!failing.has_induced_failure);
}

test "shared request storage: initialization allocation failures release all memory" {
    const Check = struct {
        fn run(a: std.mem.Allocator) !void {
            var storage = try requests.Records(requests.Record).Storage.init(a, 8);
            defer storage.deinit();
            var owned = try requests.Records(requests.Record).initOwned(a, 4);
            defer owned.deinit();
        }
    };
    try std.testing.checkAllAllocationFailures(std.testing.allocator, Check.run, .{});
}

test "shared request storage: real protocol drivers transfer the entire pool after shutdown and reject without consuming owned input" {
    const a = std.testing.allocator;
    inline for (.{ dns.doh1_driver.Doh1AsyncDriver, dns.doh2_driver.DohAsyncDriver, dns.doh3_driver.Doh3AsyncDriver, dns.doq_driver.DoqAsyncDriver }, .{ .doh1, .doh2, .doh3, .doq }) |Driver, protocol| {
        var storage = try requests.Records(requests.Record).Storage.init(a, 4);
        defer storage.deinit();
        const objects = try dns.request_objects.Storage.create(a, 4);
        defer objects.destroy();
        const config: dns.protocol.ProtocolConfig = .{
            .protocol = protocol,
            .address = "127.0.0.1",
            .port = 443,
            .tls_config = .{ .server_name = "localhost" },
            .request_capacity = 4,
            .request_storage = &storage,
            .request_objects = objects,
        };
        const first = try Driver.init(std.testing.io, a, config);
        var first_live = true;
        defer if (first_live) first.asDriver().deinit();
        const second = try Driver.init(std.testing.io, a, config);
        defer second.asDriver().deinit();
        try std.testing.expect(first.requests.storage == second.requests.storage);
        // An invalid query fails after slot reservation and leaves the full pool available.
        try std.testing.expectError(if (protocol == .doq) error.InvalidDnsPacket else error.InvalidDnsQuery, first.asDriver().submit(.{ .token = 100, .request_id = @splat(0), .dns_query = &.{}, .deadline_ns = std.math.maxInt(u64) }, a));
        for (0..4) |i| try first.asDriver().submit(.{ .token = @intCast(i + 1), .request_id = @splat(0), .dns_query = &.{ 0x12, 0x34 }, .deadline_ns = std.math.maxInt(u64) }, a);
        first.asDriver().cancel(1);
        var owned: dns.async_driver.OwnedQueryRequest = .{ .token = 5, .request_id = @splat(0), .dns_query = try a.dupe(u8, &.{ 0x12, 0x34 }), .deadline_ns = std.math.maxInt(u64) };
        defer a.free(owned.dns_query);
        const original = owned.dns_query.ptr;
        try std.testing.expectError(error.UpstreamBusy, second.asDriver().submitOwned(&owned, a));
        try std.testing.expectEqual(original, owned.dns_query.ptr);
        try std.testing.expectEqual(2, owned.dns_query.len);
        try std.testing.expectEqual(0, second.requests.count);
        first.asDriver().deinit();
        first_live = false;
        try std.testing.expectEqual(0, storage.index.count());
        for (0..4) |i| try second.asDriver().submit(.{ .token = @intCast(i + 1), .request_id = @splat(0), .dns_query = &.{ 0x12, 0x34 }, .deadline_ns = std.math.maxInt(u64) }, a);
        try std.testing.expectEqual(4, second.requests.count);
    }
}

test "shared request storage: driver initialization releases clients when owned tracker allocation fails" {
    inline for (.{ dns.doh1_driver.Doh1AsyncDriver, dns.doh2_driver.DohAsyncDriver, dns.doh3_driver.Doh3AsyncDriver, dns.doq_driver.DoqAsyncDriver }, .{ .doh1, .doh2, .doh3, .doq }) |Driver, protocol| {
        const Check = struct {
            fn run(a: std.mem.Allocator) !void {
                const driver = try Driver.init(std.testing.io, a, .{ .protocol = protocol, .address = "127.0.0.1", .port = 443, .tls_config = .{ .server_name = "localhost" }, .request_capacity = 2 });
                defer driver.asDriver().deinit();
            }
        };
        try std.testing.checkAllAllocationFailures(std.testing.allocator, Check.run, .{});
    }
}
