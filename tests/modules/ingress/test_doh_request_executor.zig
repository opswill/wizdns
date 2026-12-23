// Ingress doh request executor tests.

const std = @import("std");
const wizdns = @import("wizdns");
const ti = wizdns.internals;

const request_execute = ti.ingress.doh.request_execute;
const async_query_types = wizdns.runtime.async_query_types;
const dns_resolve = wizdns.platform.compat.dns_resolve;
const upstreams = wizdns.upstream;
const query = wizdns.query;

fn unexpectedResult(_: *anyopaque, _: async_query_types.AsyncQueryResult) void {
    unreachable;
}

fn unexpectedCompletion(_: *anyopaque, _: *request_execute.PendingOp, _: u64, _: upstreams.async_operation.UpstreamCompletion) void {
    unreachable;
}

fn dummyDispatcher() *wizdns.query.Dispatcher {
    return @ptrFromInt(@alignOf(wizdns.query.Dispatcher));
}

fn dummySourceAddress() dns_resolve.Address {
    return std.mem.zeroes(dns_resolve.Address);
}

test "ingress.doh.request.execute: rejects DNS responses before query submission" {
    const allocator = std.testing.allocator;
    const response = [_]u8{ 0x12, 0x34, 0x81, 0x80, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 'a', 0x00, 0x00, 0x01, 0x00, 0x01 };
    var callback_token: u8 = 0;

    const result = request_execute.execute(.{
        .allocator = allocator,
        .dispatcher = dummyDispatcher(),
        .listener_name = "doh-test",
        .source_addr = dummySourceAddress(),
        .request_id = .{ 1, 1, 1, 1, 1, 1, 1, 1 },
        .request = .{
            .protocol = .http2,
            .method = .post,
            .path = "/dns-query",
            .content_type = "application/dns-message",
            .body = &response,
        },
        .post_ownership = .borrowed,
        .callback_context = @ptrCast(&callback_token),
        .upstream_completion_callback = unexpectedCompletion,
        .inline_callback_context = @ptrCast(&callback_token),
        .inline_result_callback = unexpectedResult,
    });

    switch (result) {
        .submitted => return error.UnexpectedSubmission,
        .local_response => |resp_in| {
            var resp = resp_in;
            defer resp.deinit();
            try std.testing.expectEqual(@as(u16, 400), resp.status);
        },
    }
}

test "ingress.doh.request.execute: direct submit failure releases initialized context once" {
    const allocator = std.testing.allocator;
    var server = upstreams.Server{
        .name = "unsupported",
        .allocator = allocator,
        .resolver = .{ .workers = 1, .name = "unsupported", .allocator = allocator, .query_limit = wizdns.runtime.limits.DEFAULT_UPSTREAM_QUERY_CONCURRENCY, .protocol_type = .tcp },
    };
    defer server.deinit();
    var dispatcher = query.Dispatcher{
        .upstream = .{ .server = &server },
        .refresh_queue = try query.RefreshQueue.init(std.testing.io, allocator, 1, 1),
        .allocator = allocator,
    };
    defer dispatcher.refresh_queue.deinit();

    const request = [_]u8{ 0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 'a', 0x00, 0x00, 0x01, 0x00, 0x01 };
    var result = request_execute.execute(.{
        .allocator = allocator,
        .dispatcher = &dispatcher,
        .listener_name = "doh-test",
        .source_addr = dummySourceAddress(),
        .request_id = .{ 9, 8, 7, 6, 5, 4, 3, 2 },
        .request = .{
            .protocol = .http2,
            .method = .post,
            .path = "/dns-query",
            .content_type = "application/dns-message",
            .body = &request,
        },
        .post_ownership = .borrowed,
        .callback_context = @ptrCast(&dispatcher),
        .upstream_completion_callback = unexpectedCompletion,
        .inline_callback_context = @ptrCast(&dispatcher),
        .inline_result_callback = unexpectedResult,
    });

    switch (result) {
        .submitted => return error.ExpectedLocalResponse,
        .local_response => |*response| {
            defer response.deinit();
            try std.testing.expectEqual(@as(u16, 503), response.status);
        },
    }
}

test "ingress.doh.request.execute: query or context allocation failure returns server busy" {
    for ([_]bool{ false, true }) |is_get| for (0..2) |fail_index| {
        var failing = std.testing.FailingAllocator.init(std.testing.allocator, .{ .fail_index = fail_index });
        var callback_token: u8 = 0;
        var result = request_execute.execute(.{
            .allocator = failing.allocator(),
            .dispatcher = dummyDispatcher(),
            .listener_name = "doh-test",
            .source_addr = dummySourceAddress(),
            .request_id = @splat(1),
            .request = .{
                .protocol = .http2,
                .method = if (is_get) .get else .post,
                .path = if (is_get) "/dns-query?dns=EjQBAAABAAAAAAABYQAAAQAB" else "/dns-query",
                .content_type = "application/dns-message",
                .body = &.{ 0x12, 0x34, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0, 1, 'a', 0, 0, 1, 0, 1 },
            },
            .post_ownership = .allocator_owned,
            .callback_context = &callback_token,
            .upstream_completion_callback = unexpectedCompletion,
            .inline_callback_context = &callback_token,
            .inline_result_callback = unexpectedResult,
        });
        try std.testing.expect(failing.has_induced_failure);
        switch (result) {
            .submitted => return error.UnexpectedSubmission,
            .local_response => |*response| {
                defer response.deinit();
                try std.testing.expectEqual(@as(u16, 503), response.status);
            },
        }
        try std.testing.expect(failing.has_induced_failure);
    };
}
