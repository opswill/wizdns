// Drive a QUIC client to quiescence and return an owned, newly issued TLS ticket.
const std = @import("std");
const wizdns = @import("wizdns");
const ssl = wizdns.platform.bindings.ssl;
const clients = wizdns.internals.outbound.dns_client;
const async_query = @import("async_query.zig");

pub fn acquire(driver: anytype, previous: ?*ssl.SSL_SESSION, allocator: std.mem.Allocator) !*ssl.SSL_SESSION {
    const api = driver.asDriver();
    const deadline = wizdns.platform.compat.time.monotonicNs() + 5 * std.time.ns_per_s;
    var responses: std.ArrayList(clients.async_driver.QueryResponse) = .empty;
    defer {
        for (responses.items) |*response| response.body.deinit();
        responses.deinit(allocator);
    }
    var ready: clients.async_driver.DriverReady = .{};
    while (true) {
        const now = wizdns.platform.compat.time.monotonicNs();
        if (now >= deadline) return error.SessionTicketTimeout;
        const next = api.nextDeadlineNs();
        if (!ready.hasAny() and next != null and next.? <= now) {
            try api.onTimeout(now, allocator, &responses);
        } else try api.onEvent(now, ready, allocator, &responses);
        try std.testing.expectEqual(0, responses.items.len);
        if (driver.client.tls_session_cache.acquire()) |session| {
            if (session != previous and driver.client.leased_streams == 0 and driver.client.quiescentCloseDeadlineNs() != null) return session;
            ssl.SSL_SESSION_free(session);
        }
        ready = try async_query.waitReady(api, deadline, null);
    }
}
