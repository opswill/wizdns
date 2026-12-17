// Shared slow drivers release generated responses when completion allocation fails.
const std = @import("std");
const slow = @import("slow_fixtures.zig");

fn emitResponse(allocator: std.mem.Allocator, mode: slow.FakeAsyncDriver.Mode, packet: []const u8) !void {
    var fake: slow.FakeAsyncDriver = .{ .mode = mode, .rcode = 3, .raw_body = "raw response" };
    const driver = fake.asDriver();
    defer driver.deinit();
    var out: std.ArrayList(slow.async_driver_mod.QueryResponse) = .empty;
    defer {
        for (out.items) |*response| response.body.deinit();
        out.deinit(allocator);
    }
    try driver.submit(.{ .token = 7, .request_id = "SLOWTEST".*, .dns_query = packet, .deadline_ns = std.math.maxInt(u64) }, allocator);
    try driver.onTimeout(std.math.maxInt(u64), allocator, &out);
    try std.testing.expectEqual(@as(usize, 1), out.items.len);
    const response = out.items[0];
    try std.testing.expectEqual(@as(u64, 7), response.token);
    switch (mode) {
        .ok => {
            const header = try slow.dns.parseHeader(response.body.slice());
            try std.testing.expectEqual(@as(u16, 0x1234), header.id);
            try std.testing.expectEqual(@as(u4, 3), header.rcode);
        },
        .raw => try std.testing.expectEqualStrings("raw response", response.body.slice()),
        .fail => {
            try std.testing.expectEqual(error.FakeUpstreamFailed, response.err.?);
            try std.testing.expectEqual(@as(usize, 0), response.body.slice().len);
        },
    }
}

test "support: slow driver completion releases body on every allocation failure" {
    const packet = try slow.buildDnsQuery(std.testing.allocator, 0x1234, "slow.fixture.test", 1);
    defer std.testing.allocator.free(packet);
    for (std.meta.tags(slow.FakeAsyncDriver.Mode)) |mode|
        try std.testing.checkAllAllocationFailures(std.testing.allocator, emitResponse, .{ mode, packet });
}
