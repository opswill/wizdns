// Test support for listener matrix.

const std = @import("std");

pub const Client = enum {
    udp,
    tcp,
    dot,
    doh1,
    doh2,
    doh3,
    doq,
};

pub const Case = struct {
    label: []const u8,
    name: []const u8,
    protocol: []const u8,
    tls_json: []const u8,
    client: Client,
};

pub const BoundCase = struct {
    spec: Case,
    port: u16,
};

pub const cases = [_]Case{
    .{ .label = "udp-listener", .name = "udp", .protocol = "udp", .tls_json = "", .client = .udp },
    .{ .label = "tcp-listener", .name = "tcp", .protocol = "tcp", .tls_json = "", .client = .tcp },
    .{ .label = "dot-listener", .name = "dot", .protocol = "dot", .tls_json = ", \"tls\": { \"cert_file\": \"server.crt\", \"key_file\": \"server.key\", \"min_version\": \"1.2\" }", .client = .dot },
    .{ .label = "doh1-listener", .name = "doh1", .protocol = "doh", .tls_json = ", \"tls\": { \"cert_file\": \"server.crt\", \"key_file\": \"server.key\", \"min_version\": \"1.2\", \"alpn_protocols\": [\"http/1.1\"] }", .client = .doh1 },
    .{ .label = "doh2-listener", .name = "doh2", .protocol = "doh", .tls_json = ", \"tls\": { \"cert_file\": \"server.crt\", \"key_file\": \"server.key\", \"min_version\": \"1.2\", \"alpn_protocols\": [\"h2\"] }", .client = .doh2 },
    .{ .label = "doh3-listener", .name = "doh3", .protocol = "doh", .tls_json = ", \"tls\": { \"cert_file\": \"server.crt\", \"key_file\": \"server.key\", \"min_version\": \"1.3\", \"alpn_protocols\": [\"h3\"] }", .client = .doh3 },
    .{ .label = "doq-listener", .name = "doq", .protocol = "doq", .tls_json = ", \"tls\": { \"cert_file\": \"server.crt\", \"key_file\": \"server.key\", \"min_version\": \"1.3\" }", .client = .doq },
};

pub fn allocListenersJson(allocator: std.mem.Allocator, prefix: []const u8, listeners: []const BoundCase) ![]u8 {
    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(allocator);

    for (listeners, 0..) |listener, idx| {
        if (idx != 0) try out.appendSlice(allocator, ",\n");
        const line = try allocator.print(
            "    {{ \"name\": \"{s}{s}\", \"protocol\": \"{s}\", \"address\": \"127.0.0.1\", \"port\": {d}{s} }}",
            .{ prefix, listener.spec.name, listener.spec.protocol, listener.port, listener.spec.tls_json },
        );
        defer allocator.free(line);
        try out.appendSlice(allocator, line);
    }

    return out.toOwnedSlice(allocator);
}
