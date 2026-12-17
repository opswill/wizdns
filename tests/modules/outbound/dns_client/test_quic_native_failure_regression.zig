// Native QUIC/H3 failures preserve allocation causes across protocol callbacks.

const std = @import("std");
const wizdns = @import("wizdns");
const clients = wizdns.internals.outbound.dns_client;
const compat = wizdns.platform.compat;
const http3 = wizdns.platform.bindings.http3;

test "DoH3 native response callback preserves allocator failure on the connection" {
    var failing = std.testing.FailingAllocator.init(std.testing.allocator, .{});
    const allocator = failing.allocator();
    const driver = try clients.doh3_driver.Doh3AsyncDriver.init(std.testing.io, allocator, .{
        .protocol = .doh3,
        .request_capacity = 2,
        .address = "127.0.0.1",
        .port = 443,
        .tls_config = .{ .server_name = "dns.example" },
    });
    defer driver.asDriver().deinit();
    var address = compat.dns_resolve.initIp4(.{ 127, 0, 0, 1 }, 0);
    const peer = try compat.socket.socketNonBlockingCloseOnExec(address.family(), compat.socket.SOCK.DGRAM, compat.socket.IPPROTO.UDP);
    defer compat.socket.close(peer);
    try compat.socket.bind(peer, address.sockaddrConst(), address.getOsSockLen());
    try compat.socket.getsockname(peer, address.sockaddrMut(), &address.len);
    driver.client.address = address;
    const ctx = try driver.client.submitAsync(&.{ 0x12, 0x34 }, std.math.maxInt(u64));
    const conn = driver.client.conn.?;
    try std.testing.expect(conn.callback_error == null);
    _ = driver.client.pending_streams.pop();
    ctx.stream_id = 0;
    ctx.active = true;
    driver.client.active_streams.push(ctx);
    driver.client.objects.bindObject(&driver.client, ctx.stream_id, ctx);
    try std.testing.expectEqual(0, clients.doh3_request.submitRequest(conn.nghttp3_conn.?, ctx));

    // HEADERS with a zero dynamic-table prefix and the static :status=200 entry.
    const headers = [_]u8{ 1, 3, 0, 0, 0xd9 };
    try std.testing.expect(http3.conn_read_stream2(conn.nghttp3_conn.?, 0, &headers, headers.len, 0, 0) >= 0);
    try std.testing.expectEqual(@as(i32, 200), ctx.http_status);
    failing.fail_index = failing.alloc_index;
    failing.resize_fail_index = failing.resize_index;
    const data = [_]u8{ 0, 2, 0x12, 0x34 };
    const rv = http3.conn_read_stream2(conn.nghttp3_conn.?, 0, &data, data.len, 0, 0);
    try std.testing.expectEqual(http3.c.NGHTTP3_ERR_CALLBACK_FAILURE, rv);
    try std.testing.expectEqual(error.OutOfMemory, ctx.failed.?);
    try std.testing.expectEqual(@as(?anyerror, error.OutOfMemory), conn.callback_error);
    try std.testing.expect(ctx.change_queued);
}
