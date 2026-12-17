// Observability metrics buckets tests.

const std = @import("std");
const ti = @import("wizdns").internals;

const buckets = ti.observability.metrics_buckets;
const dns_resolve = @import("wizdns").platform.compat.dns_resolve;

test "observability.metrics_buckets: protocol qtype and rcode buckets collapse variants" {
    try std.testing.expectEqual(buckets.ListenerProtocol.udp, buckets.ListenerProtocol.fromString("udp"));
    try std.testing.expectEqual(buckets.ListenerProtocol.doh, buckets.ListenerProtocol.fromString("doh1"));
    try std.testing.expectEqual(buckets.ListenerProtocol.doh, buckets.ListenerProtocol.fromString("doh3"));
    try std.testing.expectEqual(buckets.ListenerProtocol.other, buckets.ListenerProtocol.fromString("smtp"));
    try std.testing.expectEqualStrings("doh", buckets.ListenerProtocol.doh.asString());

    try std.testing.expectEqual(buckets.QtypeBucket.A, buckets.QtypeBucket.fromQtype(1));
    try std.testing.expectEqual(buckets.QtypeBucket.AAAA, buckets.QtypeBucket.fromQtype(28));
    try std.testing.expectEqual(buckets.QtypeBucket.HTTPS, buckets.QtypeBucket.fromQtype(65));
    try std.testing.expectEqual(buckets.QtypeBucket.OTHER, buckets.QtypeBucket.fromQtype(65535));

    try std.testing.expectEqual(buckets.RcodeBucket.NOERROR, buckets.RcodeBucket.fromRcode(0));
    try std.testing.expectEqual(buckets.RcodeBucket.NXDOMAIN, buckets.RcodeBucket.fromRcode(3));
    try std.testing.expectEqual(buckets.RcodeBucket.OTHER, buckets.RcodeBucket.fromRcode(15));
    try std.testing.expectEqual(buckets.RcodeBucket.OTHER, buckets.RcodeBucket.fromRcode(16));
}

test "observability.metrics_buckets: address family and close reason mapping are stable" {
    try std.testing.expectEqual(buckets.AddressFamily.unknown, buckets.AddressFamily.fromAddress(null));
    try std.testing.expectEqual(buckets.AddressFamily.ipv4, buckets.AddressFamily.fromAddress(dns_resolve.initIp4(.{ 127, 0, 0, 1 }, 53)));
    try std.testing.expectEqual(buckets.AddressFamily.ipv6, buckets.AddressFamily.fromAddress(dns_resolve.initIp6(.{ 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1 }, 53, 0, 0)));

    try std.testing.expectEqual(buckets.ListenerCloseReason.peer_eof, buckets.ListenerCloseReason.fromStreamReason(.peer_eof));
    try std.testing.expectEqual(buckets.ListenerCloseReason.internal_error, buckets.ListenerCloseReason.fromStreamReason(.read_error));
    try std.testing.expectEqual(buckets.ListenerCloseReason.completed, buckets.ListenerCloseReason.fromStreamReason(.completed));
    try std.testing.expectEqualStrings("internal_error", buckets.ListenerCloseReason.internal_error.asString());

    try std.testing.expectEqual(@as(usize, @typeInfo(buckets.ListenerProtocol).@"enum".field_names.len), buckets.PROTOCOL_BUCKET_COUNT);
    try std.testing.expectEqual(@as(usize, @typeInfo(buckets.ListenerCloseReason).@"enum".field_names.len), buckets.LISTENER_CLOSE_REASON_BUCKET_COUNT);
}
