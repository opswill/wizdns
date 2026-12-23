// HTTP/1 timeout diagnostics and transport errors.

const stream_connection = @import("../../../runtime/listener/stream_connection.zig");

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
