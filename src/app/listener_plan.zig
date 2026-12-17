// Resolve listener defaults and enabled transports once at application assembly.
const std = @import("std");
const config = @import("../config/types.zig");
const manager = @import("../ingress/manager.zig");
const limits = @import("../runtime/limits.zig");
const wire = @import("../wire/mod.zig");
const dns_resolve = @import("../platform/mod.zig").compat.dns_resolve;

pub fn create(allocator: std.mem.Allocator, listeners: []const config.Listener) ![]manager.Plan {
    const plans = try allocator.alloc(manager.Plan, listeners.len);
    errdefer allocator.free(plans);
    for (listeners, plans) |listener, *plan| {
        const protocol = wire.dns_transport.Protocol.fromConfigString(listener.protocol) orelse return error.UnsupportedListenerProtocol;
        switch (protocol) {
            .udp, .tcp, .dot, .doh, .doq => {},
            else => return error.UnsupportedListenerProtocol,
        }
        if (protocol.requiresTLS() and listener.tls == null) return error.TLSConfigRequired;
        const capacity = listener.query_concurrency orelse limits.DEFAULT_LISTENER_QUERY_CONCURRENCY;
        var http: wire.alpn.DohVersions = .{};
        if (protocol == .doh) {
            const protocols = listener.tls.?.alpn_protocols orelse &wire.alpn.DEFAULT_DOH_STREAM_ALPN;
            for (protocols) |name| {
                http.http1 = http.http1 or wire.alpn.isHttp1(name);
                http.http2 = http.http2 or wire.alpn.isHttp2(name);
                http.http3 = http.http3 or wire.alpn.isHttp3(name);
            }
            if (!http.http1 and !http.http2 and !http.http3) return error.UnsupportedListenerProtocol;
        }
        const default_workers: usize = switch (protocol) {
            // UDP can run queries on its socket thread without two cross-thread handoffs.
            .udp => 1,
            .doh => if (http.http1 or http.http2) limits.DEFAULT_DOH_STREAM_WORKER_COUNT else limits.DEFAULT_LISTENER_WORKER_COUNT,
            else => limits.DEFAULT_LISTENER_WORKER_COUNT,
        };
        plan.* = .{
            .listener = listener,
            .address = try dns_resolve.parseIpLiteral(listener.address, listener.port),
            .runtime = .{
                .workers = listener.worker_count orelse default_workers,
                .capacity = capacity,
            },
            .h3_runtime = if (protocol == .doh and http.http3) .{
                .workers = listener.worker_count orelse limits.DEFAULT_LISTENER_WORKER_COUNT,
                .capacity = capacity,
            } else null,
            .http = http,
        };
    }
    return plans;
}
