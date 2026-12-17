// UDP owners share physical records while retaining socket-local IDs, token identity and cancellation quarantine.
const std = @import("std");
const dns = @import("wizdns").internals.outbound.dns_client;
const Requests = dns.udp_request_store.Requests;
const Storage = dns.udp_state.Storage;
const ms = std.time.ns_per_ms;

fn request(token: u64, deadline: u64) dns.async_driver.QueryRequest {
    return .{ .token = token, .request_id = "UDPSHARE".*, .dns_query = &.{ 0x12, 0x34 }, .deadline_ns = deadline };
}

fn owner(a: std.mem.Allocator, storage: *Storage) !Requests {
    return Requests.init(a, .{ .protocol = .udp, .address = "unit", .port = 53, .udp_storage = storage, .timeout_ms = 1 });
}

test "UDP shared storage: a skewed owner uses all records and tombstones keep their physical slots" {
    const a = std.testing.allocator;
    const storage = try Storage.create(a, 4);
    defer storage.destroy();
    var one = try owner(a, storage);
    defer one.deinit();
    var two = try owner(a, storage);
    defer two.deinit();
    for (1..5) |token| try one.submit(request(token, if (token == 1) 20 * ms else 10 * ms));
    try std.testing.expectError(error.UpstreamBusy, two.submit(request(1, 10 * ms)));
    one.cancel(2, 0);
    try std.testing.expectEqual(3, one.send_queue.len);
    try std.testing.expectEqual(1, one.send_queue.head.?.query_token);
    try std.testing.expectEqual(3, one.send_queue.head.?.send_link.next.?.query_token);
    try two.submit(request(1, 10 * ms));
    const sent = one.findByToken(1).?;
    const id = sent.id();
    one.markSent(sent);
    one.cancel(1, 0);
    try std.testing.expectEqual(2, one.live_count);
    try std.testing.expect(one.findByToken(1) == null);
    try std.testing.expect(one.findById(id) == null);
    try std.testing.expectEqual(.tombstone, one.ids.get(id).?.phase);
    try std.testing.expect(two.findByToken(1) != null);
    const owned = try a.dupe(u8, &.{ 0xab, 0xcd });
    defer a.free(owned);
    try std.testing.expectError(error.UpstreamBusy, two.submitOwned(request(2, 10 * ms), owned));
    try std.testing.expectEqualSlices(u8, &.{ 0xab, 0xcd }, owned);
    var out: std.ArrayList(dns.async_driver.QueryResponse) = .empty;
    defer out.deinit(a);
    var failing = std.testing.FailingAllocator.init(a, .{ .fail_index = 0 });
    try std.testing.expectError(error.OutOfMemory, one.expire(10 * ms, failing.allocator(), &out));
    try std.testing.expectEqual(2, one.live_count);
    try std.testing.expectError(error.UpstreamBusy, two.submit(request(2, 10 * ms)));
    try one.expire(10 * ms, a, &out);
    try std.testing.expectEqual(2, out.items.len);
    try std.testing.expectEqual(1, one.ids.count);
    try one.expire(20 * ms, a, &out);
    try std.testing.expectEqual(0, one.ids.count);
    try std.testing.expectEqual(1, two.live_count);
    for (2..5) |token| try two.submit(request(token, 20 * ms));
    try std.testing.expectEqual(4, two.live_count);
}

test "UDP shared storage: identical TXIDs in separate owners and socket close only clear their own quarantine" {
    const a = std.testing.allocator;
    const storage = try Storage.create(a, 2);
    defer storage.destroy();
    var one = try owner(a, storage);
    defer one.deinit();
    var two = try owner(a, storage);
    defer two.deinit();
    for ([_]*Requests{ &one, &two }) |requests| {
        const record = try requests.ids.reserve();
        record.* = .{ .token = 65535, .phase = .tombstone, .deadline_ns = ms };
        requests.ids.register(record);
        requests.deadlines.upsert(record, ms, 65535);
    }
    const retained = two.ids.get(65535).?;
    one.clearTombstones();
    try std.testing.expectEqual(0, one.ids.count);
    try std.testing.expectEqual(retained, two.ids.get(65535).?);
    try std.testing.expectEqual(@as(?u64, ms), two.nextDeadline());
    try one.submit(request(1, 10 * ms));
    two.clearTombstones();
    try std.testing.expectEqual(1, one.live_count);
    try std.testing.expectEqual(0, two.ids.count);
}

fn allocationFailures(a: std.mem.Allocator) !void {
    var requests = try Requests.init(a, .{ .protocol = .udp, .address = "unit", .port = 53, .request_capacity = 2 });
    defer requests.deinit();
    const query = try a.dupe(u8, &.{ 0x12, 0x34 });
    requests.submitOwned(request(1, 1000), query) catch |err| {
        a.free(query);
        return err;
    };
    requests.markSent(requests.findByToken(1).?);
    requests.cancel(1, 0);
    try requests.submit(request(1, 1000));
}

test "UDP shared storage: allocation failures return slots and owned payloads exactly once" {
    try std.testing.checkAllAllocationFailures(std.testing.allocator, allocationFailures, .{});
}

test "UDP shared storage: socket ID exhaustion is independent from free shared records" {
    const a = std.testing.allocator;
    var failing = std.testing.FailingAllocator.init(a, .{});
    const storage = try Storage.create(failing.allocator(), dns.udp_state.INTERNAL_ID_CAPACITY + 1);
    defer storage.destroy();
    var requests = try owner(a, storage);
    defer requests.deinit();
    for (1..dns.udp_state.INTERNAL_ID_CAPACITY + 1) |id| {
        const record = try requests.ids.reserve();
        record.* = .{ .token = id, .phase = .tombstone, .deadline_ns = ms };
        requests.ids.register(record);
        requests.deadlines.upsert(record, ms, id);
    }
    failing.fail_index = failing.alloc_index;
    failing.resize_fail_index = failing.resize_index;
    try std.testing.expectError(error.UpstreamBusy, requests.submit(request(1, ms)));
    try std.testing.expect(storage.records.free != null);
    try std.testing.expectEqual(65535, requests.ids.count);
    try std.testing.expect(!failing.has_induced_failure);
}

const Concurrent = struct {
    storage: *Storage,
    failed: std.atomic.Value(bool) = .init(false),
    fn run(self: *@This()) void {
        var requests = owner(std.testing.allocator, self.storage) catch {
            self.failed.store(true, .release);
            return;
        };
        defer requests.deinit();
        var out: std.ArrayList(dns.async_driver.QueryResponse) = .empty;
        for (0..128) |_| {
            for (1..3) |token| {
                requests.submit(request(token, 2 * ms)) catch {
                    self.failed.store(true, .release);
                    return;
                };
                requests.markSent(requests.findByToken(token).?);
            }
            requests.cancel(1, 0);
            requests.cancel(2, 0);
            requests.expire(2 * ms, std.testing.allocator, &out) catch {
                self.failed.store(true, .release);
                return;
            };
            if (requests.ids.count != 0 or out.items.len != 0) self.failed.store(true, .release);
        }
    }
};

test "UDP shared storage: concurrent owners reuse records and duplicate tokens without metadata allocation" {
    var failing = std.testing.FailingAllocator.init(std.testing.allocator, .{});
    const storage = try Storage.create(failing.allocator(), 8);
    defer storage.destroy();
    failing.fail_index = failing.alloc_index;
    failing.resize_fail_index = failing.resize_index;
    var shared: Concurrent = .{ .storage = storage };
    var threads: [4]std.Thread = undefined;
    var started: usize = 0;
    defer for (threads[0..started]) |thread| thread.join();
    for (&threads) |*thread| {
        thread.* = try std.Thread.spawn(.{}, Concurrent.run, .{&shared});
        started += 1;
    }
    for (threads) |thread| thread.join();
    started = 0;
    try std.testing.expect(!shared.failed.load(.acquire));
    try std.testing.expectEqual(0, storage.records.index.count());
    try std.testing.expectEqual(0, storage.tokens.count());
    try std.testing.expect(!failing.has_induced_failure);
}
