// Bounded shared DoH negotiation records and their owned query snapshots.
const std = @import("std");
const async_driver = @import("../../async_driver.zig");
const request_tracker = @import("../../async_request_tracker.zig");

pub const RequestState = struct {
    token: async_driver.QueryToken = 0,
    request_id: [8]u8 = undefined,
    dns_query: []u8 = &.{},
    deadline_ns: ?u64 = null,
    canceled: bool = false,
    prev: ?*@This() = null,
    next: ?*@This() = null,
};
pub const Requests = request_tracker.Records(RequestState);

pub fn appendOwnedQuery(requests: *Requests, req: async_driver.OwnedQueryRequest) !void {
    const record = try requests.reserve();
    record.* = .{ .token = req.token, .request_id = req.request_id, .dns_query = req.dns_query, .deadline_ns = req.deadline_ns };
    requests.register(record);
}

pub fn appendQuery(allocator: std.mem.Allocator, requests: *Requests, req: async_driver.QueryRequest) !void {
    const record = try requests.reserve();
    errdefer requests.releaseReserved(record);
    const dns_query = try allocator.dupe(u8, req.dns_query);
    record.* = .{ .token = req.token, .request_id = req.request_id, .dns_query = dns_query, .deadline_ns = req.deadline_ns };
    requests.register(record);
}

pub fn expireTimedOutToResponses(
    allocator: std.mem.Allocator,
    requests: *Requests,
    inner: ?async_driver.AsyncDriver,
    now_ns: u64,
    out_allocator: std.mem.Allocator,
    out: *std.ArrayList(async_driver.QueryResponse),
) !bool {
    const nearest = requests.nextDeadline() orelse return false;
    if (now_ns < nearest) return false;
    var expired_any = false;
    var next = requests.head;
    while (next) |req| {
        next = req.next;
        if (now_ns < req.deadline_ns.?) continue;
        try out.ensureUnusedCapacity(out_allocator, 1);
        if (inner) |driver| driver.cancel(req.token);
        const token = req.token;
        _ = removeToken(allocator, requests, token);
        out.appendAssumeCapacity(.{ .token = token, .err = error.Timeout });
        expired_any = true;
    }
    return expired_any;
}

pub fn submitToken(allocator: std.mem.Allocator, requests: *Requests, driver: async_driver.AsyncDriver, token: async_driver.QueryToken) !void {
    const req = requests.get(token) orelse return error.UnknownToken;
    try driver.submit(.{ .token = req.token, .request_id = req.request_id, .dns_query = req.dns_query, .deadline_ns = req.deadline_ns.? }, allocator);
}

pub fn submitActiveToDriver(allocator: std.mem.Allocator, requests: *Requests, driver: async_driver.AsyncDriver, now_ns: u64) !void {
    var next = requests.head;
    while (next) |req| : (next = req.next) {
        if (now_ns != 0 and now_ns >= req.deadline_ns.?) continue;
        try driver.submit(.{ .token = req.token, .request_id = req.request_id, .dns_query = req.dns_query, .deadline_ns = req.deadline_ns.? }, allocator);
    }
}

pub fn removeToken(allocator: std.mem.Allocator, requests: *Requests, token: async_driver.QueryToken) bool {
    const removed = requests.remove(token) orelse return false;
    allocator.free(removed.dns_query);
    return true;
}

pub fn deinitAll(allocator: std.mem.Allocator, requests: *Requests) void {
    while (requests.head) |req| _ = removeToken(allocator, requests, req.token);
    requests.deinit();
}
