// ingress/doh/response/types.zig - HTTP-version-neutral DoH response model.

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

pub fn textError(status: u16, body: []const u8) DoHResponse {
    return .{
        .status = status,
        .content_type = headers.TEXT_CONTENT_TYPE,
        .body = ResponseBody.borrowed(body),
    };
}

pub fn upstreamFailure() DoHResponse {
    return .{
        .status = 502,
        .content_type = headers.TEXT_CONTENT_TYPE,
        .body = ResponseBody.borrowed("upstream failure"),
    };
}

pub fn emptyUpstream() DoHResponse {
    return .{
        .status = 502,
        .content_type = headers.TEXT_CONTENT_TYPE,
        .body = ResponseBody.borrowed("empty upstream response"),
    };
}

pub fn busy() DoHResponse {
    return .{
        .status = 503,
        .content_type = headers.TEXT_CONTENT_TYPE,
        .body = ResponseBody.borrowed("server busy"),
    };
}
