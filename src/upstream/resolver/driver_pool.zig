// upstream/resolver/driver_pool.zig - async driver pool allocation helpers

const std = @import("std");
const ssl = @import("../../platform/mod.zig").bindings.ssl;
const protocols = @import("../../outbound/dns_client/protocol.zig");
const client_factory = @import("../../outbound/dns_client/client.zig");
const async_driver = @import("../../outbound/dns_client/async_driver.zig");

pub fn create(
    io: std.Io,
    allocator: std.mem.Allocator,
    proto_config: protocols.ProtocolConfig,
    driver_count: usize,
    fallback_h1_drivers: usize,
) ![]async_driver.AsyncDriver {
    const drivers = try allocator.alloc(async_driver.AsyncDriver, driver_count + fallback_h1_drivers);
    errdefer allocator.free(drivers);

    var config = proto_config;
    if (config.tls_config) |*tls| tls.trust_store = try tls.acquireTrustStore(allocator);
    defer if (config.tls_config) |tls| ssl.X509_STORE_free(tls.trust_store);

    var created: usize = 0;
    errdefer for (drivers[0..created]) |d| d.deinit();

    while (created < drivers.len) : (created += 1) {
        if (created == driver_count) {
            std.debug.assert(config.protocol == .doh);
            config.protocol = .doh1;
            config.tls_config.?.alpn_protocols = protocols.singletonAlpnSliceForProtocol(.doh1);
        }
        drivers[created] = try client_factory.createAsyncDriver(io, allocator, config);
    }

    return drivers;
}

pub fn destroy(allocator: std.mem.Allocator, drivers_opt: *?[]async_driver.AsyncDriver) void {
    if (drivers_opt.*) |drivers| {
        for (drivers) |d| d.deinit();
        allocator.free(drivers);
        drivers_opt.* = null;
    }
}

pub fn releaseResponses(out: *std.ArrayList(async_driver.QueryResponse)) void {
    for (out.items) |*resp| resp.body.deinit();
    out.clearRetainingCapacity();
}
