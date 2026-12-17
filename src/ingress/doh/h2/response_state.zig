// ingress/doh/h2/response_state.zig - HTTP/2 response state ownership.

const std = @import("std");
const response_body_mod = @import("../../../runtime/response_body.zig");

const ResponseBody = response_body_mod.ResponseBody;

pub const ResponseState = struct {
    body: ResponseBody = .empty,
    offset: usize = 0,
    status_buf: [8]u8 = undefined,
    status_len: usize = 0,

    pub fn statusSlice(self: *const ResponseState) []const u8 {
        return self.status_buf[0..self.status_len];
    }

    pub fn deinit(self: *ResponseState) void {
        self.body.deinit();
    }

    pub fn init(status: u16, body: ResponseBody) ResponseState {
        var self = ResponseState{
            .body = body,
        };
        self.status_len = (std.mem.print(&self.status_buf, "{d}", .{status}) catch unreachable).len;
        return self;
    }
};
