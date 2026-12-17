// Platform dns resolve tests.

const std = @import("std");
const wizdns = @import("wizdns");

const dns_resolve = wizdns.platform.compat.dns_resolve;
const socket = wizdns.platform.compat.socket;

test "platform.dns_resolve: resolveAddress parses IP literals" {
    const addr1 = try dns_resolve.resolveAddressBlocking("1.1.1.1", 53);
    try std.testing.expectEqual(@as(u16, 53), addr1.getPort());
    try std.testing.expectEqualDeep(dns_resolve.IpBytes{ .ip4 = .{ 1, 1, 1, 1 } }, try addr1.getIpBytes());

    const addr2 = try dns_resolve.resolveAddressBlocking("::1", 53);
    try std.testing.expectEqual(@as(u16, 53), addr2.getPort());
    try std.testing.expectEqualDeep(dns_resolve.IpBytes{ .ip6 = .{ 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1 } }, try addr2.getIpBytes());
}

test "platform.dns_resolve: resolveAddress supports hostname" {
    const addr = try dns_resolve.resolveAddressBlocking("localhost", 53);
    try std.testing.expect(addr.family() == socket.AF.INET or addr.family() == socket.AF.INET6);
    try std.testing.expectEqual(@as(u16, 53), addr.getPort());
}

test "platform.dns_resolve: isIpAddress distinguishes hostname" {
    try std.testing.expect(dns_resolve.isIpAddress("1.1.1.1"));
    try std.testing.expect(dns_resolve.isIpAddress("192.168.1.1"));
    try std.testing.expect(dns_resolve.isIpAddress("::1"));
    try std.testing.expect(dns_resolve.isIpAddress("2606:4700:4700::1111"));

    try std.testing.expect(!dns_resolve.isIpAddress("example.com"));
    try std.testing.expect(!dns_resolve.isIpAddress("dns.google"));
    try std.testing.expect(!dns_resolve.isIpAddress("localhost"));
    for ([_][]const u8{ "256.1.1.1", "1.1.1", "1.1.1.1:53", "[::1]", "::1::" }) |value| {
        try std.testing.expect(!dns_resolve.isIpAddress(value));
    }
}
