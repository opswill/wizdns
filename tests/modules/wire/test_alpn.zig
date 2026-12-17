// Wire alpn tests.

const std = @import("std");
const wizdns = @import("wizdns");

const alpn = wizdns.wire.alpn;

test "wire.alpn: DoH versions classify canonical and h3 draft tokens" {
    try std.testing.expectEqual(alpn.DohVersion.http1, alpn.classifyDohVersion("http/1.1").?.version);
    try std.testing.expectEqual(alpn.DohVersion.h2, alpn.classifyDohVersion("h2").?.version);

    const h3 = alpn.classifyDohVersion("h3-29") orelse return error.TestExpectedH3;
    try std.testing.expectEqual(alpn.DohVersion.h3, h3.version);
    try std.testing.expectEqualStrings("h3", h3.canonical_alpn);

    try std.testing.expect(alpn.classifyDohVersion("doq") == null);
    try std.testing.expect(alpn.classifyDohVersion("imap") == null);
}

test "wire.alpn: listener support helpers preserve default stream behavior" {
    try std.testing.expect(alpn.listenerDohSupportsStream(null));
    try std.testing.expect(!alpn.listenerDohSupportsH3(null));

    const stream_only = [_][]const u8{ "h2", "http/1.1" };
    try std.testing.expect(alpn.listenerDohSupportsStream(stream_only[0..]));
    try std.testing.expect(!alpn.listenerDohSupportsH3(stream_only[0..]));

    const h3_only = [_][]const u8{"h3"};
    try std.testing.expect(!alpn.listenerDohSupportsStream(h3_only[0..]));
    try std.testing.expect(alpn.listenerDohSupportsH3(h3_only[0..]));

    try std.testing.expect(alpn.isHttp3("h3-32"));
    try std.testing.expect(alpn.isDoq("doq"));
}

test "wire.alpn: scans TLS wire-format offered ALPN list" {
    const offered = "\x08http/1.1\x05h3-29\x03doq";
    try std.testing.expectEqualStrings("h3-29", alpn.firstOfferedMatching(offered, alpn.isHttp3).?);
    try std.testing.expectEqualStrings("doq", alpn.firstOfferedMatching(offered, alpn.isDoq).?);
    try std.testing.expect(alpn.firstOfferedMatching("\x05h2", alpn.isHttp3) == null);
    try std.testing.expect(alpn.firstOfferedMatching("\x05h", alpn.isHttp3) == null);
}
