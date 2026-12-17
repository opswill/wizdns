// DoH negotiation storage shares bounded records while preserving query ownership and deadlines.
const std = @import("std");
const candidates_fixture = @import("../../../support/dns/doh_candidates.zig");
const dns = @import("wizdns").internals.outbound.dns_client;
const async_driver = dns.async_driver;
const negotiation = dns.doh_auto_requests;
const Driver = dns.doh_auto_driver.DohAutoAsyncDriver;

const Inner = struct {
    submitted: usize = 0,
    tokens: [8]u64 = undefined,
    canceled: usize = 0,
    destroyed: bool = false,
    fail_submit: bool = false,
    ready: ?u64 = null,
    last_id: [8]u8 = undefined,
    last_deadline: u64 = 0,

    fn api(self: *@This()) async_driver.AsyncDriver {
        return .{ .ptr = self, .vtable = &.{ .submit = submit, .cancel = cancel, .next_deadline_ns = deadline, .poll_fd = fd, .on_event = event, .on_timeout = timeout, .metrics = metrics, .reset = reset, .bind_retirement = bindRetirement, .deinit = deinit } };
    }
    fn submit(raw: *anyopaque, req: async_driver.QueryRequest, _: std.mem.Allocator) !void {
        const self: *@This() = @ptrCast(@alignCast(raw));
        if (self.fail_submit) return error.SystemResources;
        self.tokens[self.submitted] = req.token;
        self.submitted += 1;
        self.last_id = req.request_id;
        self.last_deadline = req.deadline_ns;
    }
    fn cancel(raw: *anyopaque, _: u64) void {
        const self: *@This() = @ptrCast(@alignCast(raw));
        self.canceled += 1;
    }
    fn deadline(_: *anyopaque) ?u64 {
        return null;
    }
    fn fd(_: *anyopaque) ?async_driver.DriverFd {
        return null;
    }
    fn event(raw: *anyopaque, _: u64, _: async_driver.DriverReady, a: std.mem.Allocator, out: *std.ArrayList(async_driver.QueryResponse)) !void {
        const self: *@This() = @ptrCast(@alignCast(raw));
        if (self.ready) |token| {
            try out.append(a, .{ .token = token, .err = error.HttpError });
            self.ready = null;
        }
    }
    fn timeout(raw: *anyopaque, now: u64, a: std.mem.Allocator, out: *std.ArrayList(async_driver.QueryResponse)) !void {
        try event(raw, now, .{}, a, out);
    }
    fn metrics(_: *anyopaque) async_driver.DriverMetricsSnapshot {
        return .{};
    }
    fn bindRetirement(_: *anyopaque, _: @FieldType(dns.protocol.ProtocolConfig, "socket_retirement")) void {}
    fn reset(raw: *anyopaque) void {
        const self: *@This() = @ptrCast(@alignCast(raw));
        self.ready = null;
    }
    fn deinit(raw: *anyopaque) void {
        const self: *@This() = @ptrCast(@alignCast(raw));
        self.destroyed = true;
    }
};

fn driverWith(storage: *negotiation.Requests.Storage, inner: *Inner) !*Driver {
    const driver = try Driver.init(std.testing.io, std.testing.allocator, .{
        .protocol = .doh,
        .request_capacity = 8,
        .address = "127.0.0.1",
        .port = 443,
        .tls_config = .{ .server_name = "localhost", .alpn_protocols = &.{ "h2", "http/1.1" } },
        .negotiation_storage = storage,
    });
    candidates_fixture.replaceActive(driver, inner.api());
    return driver;
}

fn request(token: u64, bytes: []const u8, deadline_ns: u64) async_driver.QueryRequest {
    return .{ .token = token, .request_id = "AUTO0001".*, .dns_query = bytes, .deadline_ns = deadline_ns };
}

test "DoH shared negotiation: one owner fills storage and cancellation returns records across owners without metadata allocation" {
    const a = std.testing.allocator;
    var failing = std.testing.FailingAllocator.init(a, .{});
    var storage = try negotiation.Requests.Storage.init(failing.allocator(), 6);
    defer storage.deinit();
    var one: Inner = .{};
    var two: Inner = .{};
    const first = try driverWith(&storage, &one);
    defer first.asDriver().deinit();
    const second = try driverWith(&storage, &two);
    defer second.asDriver().deinit();
    failing.fail_index = failing.alloc_index;
    failing.resize_fail_index = failing.resize_index;
    var bytes = [_]u8{ 0x12, 0x34 };
    for (0..6) |i| try first.asDriver().submit(request(@intCast(i + 1), &bytes, @intCast(1000 + i)), a);
    bytes[0] = 0xff;
    try std.testing.expectEqual(@as(u8, 0x12), first.requests.get(1).?.dns_query[0]);
    try std.testing.expectEqual(6, first.requests.count);
    try std.testing.expectEqual(@as(?u64, 1000), first.asDriver().nextDeadlineNs());
    try std.testing.expectError(error.UpstreamBusy, second.asDriver().submit(request(1, &bytes, 900), a));
    try std.testing.expectEqual(0, two.submitted);
    second.asDriver().cancel(1);
    try std.testing.expectEqual(0, one.canceled);
    first.asDriver().cancel(1);
    try std.testing.expectEqual(1, one.canceled);
    try std.testing.expectEqual(@as(?u64, 1001), first.asDriver().nextDeadlineNs());
    try first.asDriver().submit(request(7, &bytes, 1200), a);
    first.asDriver().cancel(2);
    try second.asDriver().submit(request(7, &bytes, 900), a);
    try std.testing.expect(first.requests.get(7) != second.requests.get(7));
    try std.testing.expectEqual(@as(?u64, 900), second.asDriver().nextDeadlineNs());
    try std.testing.expectEqualStrings("AUTO0001", two.last_id[0..]);
    try std.testing.expectEqual(900, two.last_deadline);
    one.ready = 1;
    var out: std.ArrayList(async_driver.QueryResponse) = .empty;
    defer out.deinit(a);
    try first.asDriver().onEvent(100, .{}, a, &out);
    try std.testing.expectEqual(0, out.items.len);
    try std.testing.expect(!first.candidate_confirmed);
    try std.testing.expectEqual(6, storage.index.count());
    try std.testing.expect(!failing.has_induced_failure);
}

test "DoH shared negotiation: rejected and failed owned submission preserve the caller buffer while successful completion frees it" {
    const a = std.testing.allocator;
    var storage = try negotiation.Requests.Storage.init(a, 1);
    defer storage.deinit();
    var inner: Inner = .{};
    const driver = try driverWith(&storage, &inner);
    defer driver.asDriver().deinit();
    try driver.asDriver().submit(request(1, &.{ 0x12, 0x34 }, 2000), a);
    var owned: async_driver.OwnedQueryRequest = .{ .token = 2, .request_id = "AUTOOWN1".*, .dns_query = try a.dupe(u8, &.{ 0xab, 0xcd }), .deadline_ns = 2000 };
    defer a.free(owned.dns_query);
    const original = owned.dns_query.ptr;
    try std.testing.expectError(error.UpstreamBusy, driver.asDriver().submitOwned(&owned, a));
    try std.testing.expect(owned.dns_query.ptr == original and owned.dns_query.len == 2);
    driver.asDriver().cancel(1);
    inner = .{ .fail_submit = true };
    driver.inner = driver.candidates[0].driver.?;
    try std.testing.expectError(error.SystemResources, driver.asDriver().submitOwned(&owned, a));
    try std.testing.expect(owned.dns_query.ptr == original and owned.dns_query.len == 2);
    try std.testing.expectEqual(0, driver.requests.count);
    inner.fail_submit = false;
    try driver.asDriver().submitOwned(&owned, a);
    try std.testing.expectEqual(0, owned.dns_query.len);
    try std.testing.expect(driver.requests.get(2).?.dns_query.ptr == original);
    inner.ready = 2;
    var out: std.ArrayList(async_driver.QueryResponse) = .empty;
    defer out.deinit(a);
    try driver.asDriver().onEvent(100, .{}, a, &out);
    try std.testing.expectEqual(1, out.items.len);
    try std.testing.expectEqual(@as(?anyerror, error.HttpError), out.items[0].err);
    try std.testing.expectEqual(0, storage.index.count());
    try std.testing.expect(driver.candidate_confirmed);
    var direct: async_driver.OwnedQueryRequest = .{ .token = 3, .request_id = "AUTOOWN2".*, .dns_query = try a.dupe(u8, &.{ 0, 1 }), .deadline_ns = 3000 };
    defer a.free(direct.dns_query);
    try driver.asDriver().submitOwned(&direct, a);
    try std.testing.expectEqual(0, direct.dns_query.len);
    try std.testing.expectEqual(0, storage.index.count());
}

test "DoH shared negotiation: snapshot and timeout output OOM retain ownership and absolute deadlines" {
    const a = std.testing.allocator;
    var storage = try negotiation.Requests.Storage.init(a, 2);
    defer storage.deinit();
    var records = negotiation.Requests.initShared(&storage);
    defer negotiation.deinitAll(a, &records);
    var failing = std.testing.FailingAllocator.init(a, .{ .fail_index = 0 });
    try std.testing.expectError(error.OutOfMemory, negotiation.appendQuery(failing.allocator(), &records, request(1, &.{ 0x12, 0x34 }, 50)));
    try std.testing.expectEqual(0, records.count);
    try std.testing.expectEqual(0, storage.index.count());
    try negotiation.appendQuery(a, &records, request(1, &.{ 0x12, 0x34 }, 50));
    try negotiation.appendQuery(a, &records, request(2, &.{ 0x12, 0x34 }, 100));
    var out: std.ArrayList(async_driver.QueryResponse) = .empty;
    defer out.deinit(a);
    try std.testing.expectError(error.OutOfMemory, negotiation.expireTimedOutToResponses(a, &records, null, 50, failing.allocator(), &out));
    try std.testing.expectEqual(2, records.count);
    try std.testing.expectEqual(@as(?u64, 50), records.nextDeadline());
    try std.testing.expect(try negotiation.expireTimedOutToResponses(a, &records, null, 50, a, &out));
    try std.testing.expectEqual(1, out.items.len);
    try std.testing.expectEqual(1, out.items[0].token);
    try std.testing.expectEqual(@as(?u64, 100), records.nextDeadline());
    try std.testing.expectEqual(@as(?anyerror, error.Timeout), out.items[0].err);
}

test "DoH shared negotiation: standalone initialization requires capacity and rolls back every storage allocation" {
    try std.testing.expectError(error.InvalidCapacity, Driver.init(std.testing.io, std.testing.allocator, .{ .protocol = .doh, .address = "127.0.0.1", .port = 443, .tls_config = .{ .server_name = "localhost" } }));
    const Check = struct {
        fn run(a: std.mem.Allocator) !void {
            var storage = try negotiation.Requests.Storage.init(a, 4);
            defer storage.deinit();
            const driver = try Driver.init(std.testing.io, a, .{ .protocol = .doh, .address = "127.0.0.1", .port = 443, .tls_config = .{ .server_name = "localhost" }, .negotiation_storage = &storage, .request_capacity = 4 });
            defer driver.asDriver().deinit();
        }
    };
    try std.testing.checkAllAllocationFailures(std.testing.allocator, Check.run, .{});
}

test "DoH shared negotiation: candidate replay keeps FIFO snapshots and original deadlines while skipping expired requests" {
    const a = std.testing.allocator;
    var storage = try negotiation.Requests.Storage.init(a, 4);
    defer storage.deinit();
    var records = negotiation.Requests.initShared(&storage);
    defer negotiation.deinitAll(a, &records);
    for ([_]u64{ 10, 30, 20, 30 }, 0..) |deadline_ns, i| try negotiation.appendQuery(a, &records, request(@intCast(i + 1), &.{ 0x12, 0x34 }, deadline_ns));
    try std.testing.expect(negotiation.removeToken(a, &records, 3));
    try negotiation.appendQuery(a, &records, request(5, &.{ 0x56, 0x78 }, 40));
    var inner: Inner = .{};
    try negotiation.submitActiveToDriver(a, &records, inner.api(), 15);
    try std.testing.expectEqualSlices(u64, &.{ 2, 4, 5 }, inner.tokens[0..inner.submitted]);
    try std.testing.expectEqual(40, inner.last_deadline);
    try std.testing.expectEqual(@as(?u64, 10), records.nextDeadline());
    try negotiation.submitToken(a, &records, inner.api(), 2);
    try std.testing.expectEqual(30, inner.last_deadline);
    try std.testing.expectError(error.UnknownToken, negotiation.submitToken(a, &records, inner.api(), 3));
    try std.testing.expectEqual(4, inner.submitted);
    try std.testing.expectEqualStrings("AUTO0001", inner.last_id[0..]);
}
