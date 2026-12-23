// Ingress doh http1 state policy tests.

const std = @import("std");
const ti = @import("wizdns").internals;

const http1_state = ti.ingress.doh.h1_state;
const stream_connection = @import("wizdns").runtime.listener.stream_connection;

test "ingress.doh.http1: keep-alive header advertises stable idle timeout" {
    var buf: [64]u8 = undefined;
    const value = try http1_state.formatConnectionHeaderValue(&buf, true);
    try std.testing.expectEqualStrings("keep-alive\r\nKeep-Alive: timeout=5", value);
}

test "ingress.doh.http1: close header is explicit for non keep-alive response" {
    var buf: [64]u8 = undefined;
    const value = try http1_state.formatConnectionHeaderValue(&buf, false);
    try std.testing.expectEqualStrings("close", value);
}

test "ingress.doh.http1: read deadline prefers request and query progress" {
    try std.testing.expectEqual(http1_state.HTTP_REQUEST_TIMEOUT_MS, http1_state.readDeadlineTimeoutMsForState(true, true));
    try std.testing.expectEqual(http1_state.HTTP_REQUEST_TIMEOUT_MS, http1_state.readDeadlineTimeoutMsForState(true, false));
    try std.testing.expectEqual(http1_state.HTTP1_QUERY_TIMEOUT_MS, http1_state.readDeadlineTimeoutMsForState(false, true));
    try std.testing.expectEqual(http1_state.HTTP1_IDLE_TIMEOUT_MS, http1_state.readDeadlineTimeoutMsForState(false, false));
}

test "ingress.doh.http1: reading interest pauses socket reads when pipeline is saturated" {
    try std.testing.expectEqual(stream_connection.PollInterest.none(), http1_state.readingPollInterestForState(false, false, .read));
    try std.testing.expectEqual(stream_connection.PollInterest.writable(), http1_state.readingPollInterestForState(false, true, .write));
    try std.testing.expectEqual(stream_connection.PollInterest.readable(), http1_state.readingPollInterestForState(true, false, .read));
}

test "HTTP1 poll interest follows the TLS wait direction" {
    try std.testing.expectEqual(stream_connection.PollInterest.writable(), http1_state.readingPollInterestForState(true, false, .write));
    try std.testing.expectEqual(stream_connection.PollInterest.readable(), http1_state.tlsIoPollInterest(.read));
}
