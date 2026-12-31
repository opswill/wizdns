// Validates upstream DNS responses and transfers ownership of accepted bodies.

const ResponseBody = @import("../../runtime/response_body.zig").ResponseBody;
const logger = @import("../../observability/logger.zig");
const async_driver = @import("../../outbound/dns_client/async_driver.zig");
const response_validation = @import("../../wire/dns/response_validation.zig");

const SCOPE = "upstream.resolver";

pub const OwnedQueryResponse = struct {
    body: ResponseBody,
    effective_rcode: u16,
    layout: ?response_validation.Layout = null,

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
    const inspection: response_validation.Inspection = if (owned.validated) |validated| blk: {
        if (!validated.matches(body, expectation)) return error.InvalidUpstreamResponse;
        break :blk .{ .layout = validated.layout, .effective_rcode = validated.effective_rcode };
    } else response_validation.inspect(body, expectation) catch return error.InvalidUpstreamResponse;
    logger.debugWithId(SCOPE, request_id, "上游查询成功: upstream={s} response_len={d}", .{ upstream_name, body.len });
    return .{ .body = ResponseBody.moveFrom(&owned.body), .effective_rcode = inspection.effective_rcode, .layout = inspection.layout };
}
