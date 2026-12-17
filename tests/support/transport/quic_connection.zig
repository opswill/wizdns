// Pending native QUIC connections exercise failure cleanup before packet keys exist.
const std = @import("std");
const clients = @import("wizdns").internals.outbound.dns_client;
const Driver = clients.doq_driver.DoqAsyncDriver;

pub fn createPending() !*Driver {
    const driver = try Driver.init(std.testing.io, std.testing.allocator, .{
        .protocol = .doq,
        .request_capacity = 1,
        .address = "127.0.0.1",
        .port = 443,
        .tls_config = .{ .insecure_skip_verify = true },
    });
    errdefer driver.asDriver().deinit();
    const client = &driver.client;
    const Connection = @typeInfo(@TypeOf(client.conn.?)).pointer.child;
    client.conn = try Connection.init(client, client.allocator, client.ssl_ctx, client.address, client.config.tls_config, null, null, client.config.timeout_ms);
    return driver;
}
