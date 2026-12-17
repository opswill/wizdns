// upstream/resolver/response.zig - resolver response ownership and query helper utilities

const ResponseBody = @import("../../runtime/response_body.zig").ResponseBody;
const logger = @import("../../observability/logger.zig");
const async_driver = @import("../../outbound/dns_client/async_driver.zig");
const response_validation = @import("../../wire/dns/response_validation.zig");
const compat_time = @import("../../platform/mod.zig").compat.time;

const SCOPE = "upstream.resolver";

pub const OwnedQueryResponse = struct {
    body: ResponseBody,
    effective_rcode: u16,

    pub fn deinit(self: *OwnedQueryResponse) void {
        self.body.deinit();
    }
};

/// Consumes resp on success and failure; validation never changes the body allocator.
pub fn completeQueryResponse(
    request_id: []const u8,
    upstream_name: []const u8,
    resp: async_driver.QueryResponse,
    expectation: response_validation.QueryExpectation,
) !OwnedQueryResponse {
    var owned = resp;
    defer owned.body.deinit();
    if (owned.err) |err| {
        logger.errWithId(SCOPE, request_id, "上游查询失败: upstream={s} error={s}", .{ upstream_name, @errorName(err) });
        return err;
    }
    const body = owned.body.slice();
    if (owned.drop or body.len == 0) return error.NoResponse;
    const effective_rcode = if (owned.validated) |validated| blk: {
        if (!validated.matches(body, expectation)) return error.InvalidUpstreamResponse;
        break :blk validated.effective_rcode;
    } else response_validation.validateResponseMatchesExpectation(body, expectation) catch return error.InvalidUpstreamResponse;
    logger.debugWithId(SCOPE, request_id, "上游查询成功: upstream={s} response_len={d}", .{ upstream_name, body.len });
    return .{ .body = ResponseBody.moveFrom(&owned.body), .effective_rcode = effective_rcode };
}

pub fn deadlineToPollMs(now_ns: u64, deadline_ns: ?u64) i32 {
    if (deadline_ns) |deadline| {
        if (deadline <= now_ns) return 0;
        return compat_time.pollTimeoutMs(deadline - now_ns);
    }
    return -1;
}

pub fn encodeRequestId(request_id: []const u8) [8]u8 {
    var request_id_arr: [8]u8 = @splat(0);
    const copy_len = @min(request_id.len, request_id_arr.len);
    @memcpy(request_id_arr[0..copy_len], request_id[0..copy_len]);
    return request_id_arr;
}
