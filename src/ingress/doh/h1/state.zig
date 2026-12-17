// HTTP/1 connection state policy helpers.

const std = @import("std");
const stream_connection = @import("../../../runtime/listener/stream_connection.zig");

pub const HTTP_REQUEST_TIMEOUT_MS: u64 = 5_000;
pub const HTTP1_QUERY_TIMEOUT_MS: u64 = 5_000;
pub const HTTP1_IDLE_TIMEOUT_MS: u64 = 5_000;

pub const WaitIo = enum {
    read,
    write,
};

pub fn tlsIoPollInterest(base: WaitIo, wait_io: WaitIo) stream_connection.PollInterest {
    var want_read = base == .read;
    var want_write = base == .write;
    if (wait_io == .read) want_read = true;
    if (wait_io == .write) want_write = true;

    if (want_read and want_write) return .readWrite();
    if (want_write) return .writable();
    return .readable();
}

pub fn readDeadlineTimeoutMsForState(has_pending_input: bool, has_pending_work: bool) u64 {
    if (has_pending_input) return HTTP_REQUEST_TIMEOUT_MS;
    if (has_pending_work) return HTTP1_QUERY_TIMEOUT_MS;
    return HTTP1_IDLE_TIMEOUT_MS;
}

pub fn readingPollInterestForState(can_accept_more_requests: bool, has_pending_input: bool, wait_io: WaitIo) stream_connection.PollInterest {
    if (can_accept_more_requests) {
        return tlsIoPollInterest(.read, wait_io);
    }
    if (wait_io == .write and has_pending_input) {
        return .writable();
    }
    return .none();
}

pub fn formatConnectionHeaderValue(buf: *[64]u8, keep_alive: bool) ![]const u8 {
    if (!keep_alive) return "close";

    const keepalive_seconds = @max(@as(u64, 1), @divCeil(@as(u64, HTTP1_IDLE_TIMEOUT_MS), std.time.ms_per_s));
    return std.mem.print(buf, "keep-alive\r\nKeep-Alive: timeout={d}", .{keepalive_seconds});
}
