// Upstream protocol config owner tests.

const std = @import("std");
const ti = @import("wizdns").internals;

const protocol = ti.outbound.dns_client.protocol;
const owner = ti.upstream.resolver.protocol_config_owner;

test "upstream.resolver.protocol_config_owner: clone deeply owns nested strings" {
    const allocator = std.testing.allocator;
    const alpns = [_][]const u8{ "h2", "http/1.1" };
    const src = protocol.ProtocolConfig{
        .protocol = .doh2,
        .address = "dns.example",
        .port = 443,
        .tls_config = .{
            .server_name = "dns.example",
            .ca_file = "/ca.pem",
            .cert_file = "/cert.pem",
            .key_file = "/key.pem",
            .alpn_protocols = alpns[0..],
        },
        .proxy = .{
            .address = "proxy.example",
            .port = 1080,
            .username = "user",
            .password = "pass",
        },
        .timeout_ms = 1234,
        .request_capacity = 77,
    };

    var cloned = try owner.clone(allocator, src);
    defer owner.free(allocator, &cloned);

    try std.testing.expectEqual(src.protocol, cloned.protocol);
    try std.testing.expectEqual(src.port, cloned.port);
    try std.testing.expectEqual(src.timeout_ms, cloned.timeout_ms);
    try std.testing.expectEqual(src.request_capacity, cloned.request_capacity);
    try std.testing.expectEqualStrings(src.address, cloned.address);
    try std.testing.expect(src.address.ptr != cloned.address.ptr);

    const tls = cloned.tls_config orelse return error.TestExpectedTlsConfig;
    try std.testing.expectEqualStrings("dns.example", tls.server_name.?);
    try std.testing.expect(tls.server_name.?.ptr != src.tls_config.?.server_name.?.ptr);
    try std.testing.expectEqualStrings("/ca.pem", tls.ca_file.?);
    try std.testing.expectEqualStrings("/cert.pem", tls.cert_file.?);
    try std.testing.expectEqualStrings("/key.pem", tls.key_file.?);
    try std.testing.expectEqual(@as(usize, 2), tls.alpn_protocols.?.len);
    try std.testing.expectEqualStrings("h2", tls.alpn_protocols.?[0]);
    try std.testing.expect(tls.alpn_protocols.?[0].ptr != src.tls_config.?.alpn_protocols.?[0].ptr);

    const proxy = cloned.proxy orelse return error.TestExpectedProxyConfig;
    try std.testing.expectEqualStrings("proxy.example", proxy.address);
    try std.testing.expect(proxy.address.ptr != src.proxy.?.address.ptr);
    try std.testing.expectEqualStrings("user", proxy.username.?);
    try std.testing.expectEqualStrings("pass", proxy.password.?);
}

test "upstream.resolver.protocol_config_owner: free resets config after releasing ownership" {
    const allocator = std.testing.allocator;
    var cloned = try owner.clone(allocator, .{
        .protocol = .udp,
        .request_capacity = 8,
        .address = "127.0.0.1",
        .port = 53,
    });

    owner.free(allocator, &cloned);
    try std.testing.expectEqual(.udp, cloned.protocol);
    try std.testing.expectEqualStrings("", cloned.address);
    try std.testing.expectEqual(@as(u16, 0), cloned.port);
    try std.testing.expect(cloned.tls_config == null);
    try std.testing.expect(cloned.proxy == null);
}

fn cloneWithAllocationFailures(allocator: std.mem.Allocator) !void {
    var cloned = try owner.clone(allocator, .{
        .protocol = .doh2,
        .request_capacity = 8,
        .address = "dns.example",
        .port = 443,
        .tls_config = .{
            .server_name = "dns.example",
            .ca_file = "/ca.pem",
            .ca_path = "/certs",
            .cert_file = "/cert.pem",
            .key_file = "/key.pem",
            .alpn_protocols = &.{ "h2", "http/1.1" },
        },
        .proxy = .{
            .address = "proxy.example",
            .port = 1080,
            .username = "user",
            .password = "pass",
        },
    });
    defer owner.free(allocator, &cloned);
}

test "upstream.resolver.protocol_config_owner: allocation failure releases all nested ownership" {
    try std.testing.checkAllAllocationFailures(std.testing.allocator, cloneWithAllocationFailures, .{});
}
