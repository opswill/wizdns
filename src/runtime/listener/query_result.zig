// runtime/listener/query_result.zig - listener query result ownership and SERVFAIL fallback
const std = @import("std");

const response_body_mod = @import("../response_body.zig");
const dns_packet = @import("../../wire/dns/mod.zig");

const ResponseBody = response_body_mod.ResponseBody;

pub const QueryResult = struct {
    response_body: ResponseBody = .empty,
    drop: bool = false,

    pub fn deinit(self: *QueryResult) void {
        self.response_body.deinit();
        self.drop = false;
    }

    pub fn bodySlice(self: *const QueryResult) []const u8 {
        return self.response_body.slice();
    }

    pub fn moveBody(self: *QueryResult) ResponseBody {
        return ResponseBody.moveFrom(&self.response_body);
    }
};

pub fn buildServfailResponse(allocator: std.mem.Allocator, query: []const u8) ?QueryResult {
    // Prefer SERVFAIL; callers fall back to drop if response construction fails.
    const packet = dns_packet.buildRejectResponse(query, 2, allocator) catch return null;
    return .{ .response_body = ResponseBody.allocatorOwned(allocator, packet) };
}

pub fn buildServfailBody(allocator: std.mem.Allocator, query: []const u8) ?ResponseBody {
    var result = buildServfailResponse(allocator, query) orelse return null;
    return result.moveBody();
}
