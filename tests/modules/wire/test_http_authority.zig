// Verifies authority formatting for DNS upstreams and parsed resource URIs.

const std = @import("std");
const HttpAuthority = @import("wizdns").wire.http_authority;

test "wire.http_authority: brackets IPv6 exactly once and preserves non-default ports" {
    for ([_]struct { host: []const u8, port: u16, default: u16, expected: []const u8 }{
        .{ .host = "dns.example", .port = 443, .default = 443, .expected = "dns.example" },
        .{ .host = "dns.example", .port = 8443, .default = 443, .expected = "dns.example:8443" },
        .{ .host = "127.0.0.1", .port = 8080, .default = 80, .expected = "127.0.0.1:8080" },
        .{ .host = "2001:db8::1", .port = 443, .default = 443, .expected = "[2001:db8::1]" },
        .{ .host = "2001:db8::1", .port = 8443, .default = 443, .expected = "[2001:db8::1]:8443" },
        .{ .host = "[::1]", .port = 80, .default = 80, .expected = "[::1]" },
        .{ .host = "[::1]", .port = 8080, .default = 80, .expected = "[::1]:8080" },
    }) |case| {
        const text = try std.testing.allocator.print("{f}", .{HttpAuthority{
            .host = case.host,
            .port = case.port,
            .default_port = case.default,
        }});
        defer std.testing.allocator.free(text);
        try std.testing.expectEqualStrings(case.expected, text);
    }
}
