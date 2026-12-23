// DoH query outcomes and local HTTP responses.

const std = @import("std");
const async_types = @import("../../../runtime/async_query_types.zig");
const query_result = @import("../../../runtime/listener/query_result.zig");
const ResponseBody = @import("../../../runtime/response_body.zig").ResponseBody;
const headers = @import("headers.zig");

pub const DoHResponse = struct {
    status: u16,
    content_type: []const u8,
    body: ResponseBody = .empty,

    pub fn deinit(self: *DoHResponse) void {
        self.body.deinit();
    }

    pub fn bodySlice(self: *const DoHResponse) []const u8 {
        return self.body.slice();
    }
};

/// A null result requires HTTP 502 because no DNS SERVFAIL could be built.
pub fn takeDnsResult(
    allocator: std.mem.Allocator,
    result: *async_types.AsyncQueryResult,
    cancel_flag: ?*async_types.CancelFlag,
) ?query_result.QueryResult {
    return switch (result.kind) {
        .ok => .{ .response_body = result.moveBody() },
        .drop => .{ .drop = true },
        .failed => {
            const canceled = if (result.err) |err| err == error.Canceled else false;
            if (canceled or async_types.CancelFlag.isCanceled(cancel_flag)) return .{ .drop = true };
            return query_result.buildServfailResponse(allocator, result.input_query);
        },
    };
}

pub fn textError(status: u16, body: []const u8) DoHResponse {
    return .{
        .status = status,
        .content_type = headers.TEXT_CONTENT_TYPE,
        .body = ResponseBody.borrowed(body),
    };
}

pub fn upstreamFailure() DoHResponse {
    return textError(502, "upstream failure");
}

pub fn emptyUpstream() DoHResponse {
    return textError(502, "empty upstream response");
}

pub fn busy() DoHResponse {
    return textError(503, "server busy");
}
