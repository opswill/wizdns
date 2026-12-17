// HTTP/1 connection close reason helpers.

const stream_connection = @import("../../../runtime/listener/stream_connection.zig");
const stats_mod = @import("stats.zig");

const CloseReason = stats_mod.CloseReason;

pub fn mapCloseReason(reason: CloseReason) stream_connection.StreamCloseReason {
    return switch (reason) {
        .completed, .drop => .completed,
        .peer_eof => .peer_eof,
        .peer_hup => .peer_hup,
        .idle_timeout, .request_timeout => .timeout,
        .queue_full => .queue_full,
        .internal_error, .poll_error => .internal_error,
        .bad_request => .protocol_error,
        .read_error => .read_error,
        .write_error => .write_error,
        .stopping => .stopping,
    };
}

pub fn mapStreamCloseReason(
    phase: anytype,
    has_pending_input: bool,
    reason: stream_connection.StreamCloseReason,
) CloseReason {
    return switch (reason) {
        .peer_eof => .peer_eof,
        .peer_hup => .peer_hup,
        .timeout => if (phase == .reading and !has_pending_input) .idle_timeout else .request_timeout,
        .queue_full => .queue_full,
        .read_error => .read_error,
        .write_error => .write_error,
        .protocol_error => .bad_request,
        .internal_error => .internal_error,
        .stopping => .stopping,
        .completed => .completed,
    };
}

pub fn timeoutReason(_: anytype) stream_connection.StreamCloseReason {
    return .timeout;
}

pub fn timeoutReasonLabel(
    phase: anytype,
    has_pending_input: bool,
    has_pending_requests: bool,
    has_inflight_requests: bool,
) []const u8 {
    return switch (phase) {
        .reading => if (has_pending_input)
            "请求超时"
        else if (has_pending_requests or has_inflight_requests)
            "查询超时"
        else
            "空闲超时",
        .writing => "请求超时",
    };
}

pub fn driveErrorReason(err: anyerror) stream_connection.StreamCloseReason {
    return switch (err) {
        error.EndOfStream => .peer_eof,
        error.SSLReadFailed => .read_error,
        else => .internal_error,
    };
}
