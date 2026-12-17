// Real nghttp2 flow control preserves blocked response bodies and isolates stream reset.
const std = @import("std");
const wizdns = @import("wizdns");
const h2 = wizdns.platform.bindings.http2;
const send = wizdns.internals.ingress.doh.h2_send;
const ng = wizdns.internals.ingress.doh.h2_nghttp;
const doh = wizdns.internals.ingress.doh;
const Storage = doh.h2_stream_storage.Storage;
const Context = doh.h2_context.ConnContext;
const Stream = doh.h2_stream_state.StreamState;
const Body = wizdns.runtime.response_body.ResponseBody;

const Received = struct {
    bytes: [2]usize = .{ 0, 0 },
    closed: [2]usize = .{ 0, 0 },
    codes: [2]u32 = .{ 0, 0 },
    invalid: bool = false,
    fn data(_: ?*h2.nghttp2_session, _: u8, id: i32, bytes: [*]const u8, len: usize, ctx: ?*anyopaque) callconv(.c) c_int {
        const self: *@This() = @ptrCast(@alignCast(ctx.?));
        if (id != 1 and id != 3) return h2.NGHTTP2_ERR_CALLBACK_FAILURE;
        const index: usize = @intCast(@divTrunc(id, 2));
        for (bytes[0..len], 0..) |byte, offset| {
            if (byte != @as(u8, @intCast((self.bytes[index] + offset + index) % 251))) self.invalid = true;
        }
        self.bytes[index] += len;
        return 0;
    }
    fn close(_: ?*h2.nghttp2_session, id: i32, code: u32, ctx: ?*anyopaque) callconv(.c) c_int {
        const self: *@This() = @ptrCast(@alignCast(ctx.?));
        if (id != 1 and id != 3) return h2.NGHTTP2_ERR_CALLBACK_FAILURE;
        const index: usize = @intCast(@divTrunc(id, 2));
        self.closed[index] += 1;
        self.codes[index] = code;
        return 0;
    }
};
fn closeServerStream(session: ?*h2.nghttp2_session, id: i32, _: u32, user_data: ?*anyopaque) callconv(.c) c_int {
    const ctx: *Context = @ptrCast(@alignCast(user_data.?));
    const state: *Stream = @ptrCast(@alignCast(h2.nghttp2_session_get_stream_user_data(session, id).?));
    _ = h2.nghttp2_session_set_stream_user_data(session, id, null);
    ctx.closeStreamState(state);
    return 0;
}

fn transfer(from: ?*h2.nghttp2_session, to: ?*h2.nghttp2_session) !void {
    var pending: std.ArrayList(u8) = .empty;
    defer pending.deinit(std.testing.allocator);
    try send.fillPendingSendFromNghttp2(std.testing.allocator, &pending, from);
    if (pending.items.len != 0) try std.testing.expectEqual(@as(isize, @intCast(pending.items.len)), h2.nghttp2_session_mem_recv2(to, pending.items.ptr, pending.items.len));
}
fn setWindow(client: ?*h2.nghttp2_session, bytes: u32) !void {
    const setting = [_]h2.nghttp2_settings_entry{.{ .settings_id = 4, .value = bytes }}; // SETTINGS_INITIAL_WINDOW_SIZE
    try std.testing.expectEqual(@as(c_int, 0), h2.nghttp2_submit_settings(client, 0, &setting, setting.len));
}

test "H2 exhausted windows resume bodies or reset one stream while the sibling completes" {
    for ([_]u32{ 0, 1024 }) |initial_window| {
        for ([_]bool{ false, true }) |cancel_first| {
            var observed: Received = .{};
            var callbacks: ?*h2.nghttp2_session_callbacks = null;
            try std.testing.expectEqual(@as(c_int, 0), h2.nghttp2_session_callbacks_new(&callbacks));
            defer h2.nghttp2_session_callbacks_del(callbacks);
            h2.nghttp2_session_callbacks_set_on_data_chunk_recv_callback(callbacks, Received.data);
            h2.nghttp2_session_callbacks_set_on_stream_close_callback(callbacks, Received.close);
            var storage = try Storage.init(std.testing.allocator, 2);
            defer storage.deinit();
            var owner: u8 = 0;
            var ctx = Context.init(&storage, &owner, undefined, wizdns.platform.compat.dns_resolve.initIp4(.{ 127, 0, 0, 1 }, 1), undefined);
            defer ctx.deinit();
            var states: [2]*Stream = undefined;
            var client: ?*h2.nghttp2_session = null;
            try std.testing.expectEqual(@as(c_int, 0), h2.nghttp2_session_client_new2(&client, callbacks, &observed, null));
            defer h2.nghttp2_session_del(client);
            var server: ?*h2.nghttp2_session = null;
            var server_callbacks: ?*h2.nghttp2_session_callbacks = null;
            try std.testing.expectEqual(@as(c_int, 0), h2.nghttp2_session_callbacks_new(&server_callbacks));
            defer h2.nghttp2_session_callbacks_del(server_callbacks);
            h2.nghttp2_session_callbacks_set_on_stream_close_callback(server_callbacks, closeServerStream);
            try std.testing.expectEqual(@as(c_int, 0), h2.nghttp2_session_server_new2(&server, server_callbacks, &ctx, null));
            defer h2.nghttp2_session_del(server);
            try setWindow(client, initial_window);
            try std.testing.expectEqual(@as(c_int, 0), h2.nghttp2_submit_settings(server, 0, null, 0));
            try transfer(client, server);
            try transfer(server, client);
            try transfer(client, server);
            for (&states, 0..) |*state, index| {
                const headers = [_]h2.nghttp2_nv{ ng.makeNv(":method", "GET"), ng.makeNv(":scheme", "https"), ng.makeNv(":authority", "localhost"), ng.makeNv(":path", "/dns-query") };
                const id = h2.nghttp2_submit_request2(client, null, &headers, headers.len, null, null);
                try std.testing.expectEqual(@as(i32, @intCast(index * 2 + 1)), id);
                try transfer(client, server);
                state.* = try ctx.createStream(id);
                try std.testing.expectEqual(@as(c_int, 0), h2.nghttp2_session_set_stream_user_data(server, id, state.*));
                const bytes = try std.testing.allocator.alloc(u8, 16384);
                for (bytes, 0..) |*byte, offset| byte.* = @intCast((offset + index) % 251);
                var body = Body.allocatorOwned(std.testing.allocator, bytes);
                defer body.deinit();
                try doh.h2_response_submit.submitResponseForState(server, state.*, 200, "application/dns-message", &body);
                try std.testing.expectEqual(0, body.slice().len);
            }
            try transfer(server, client);
            for (states) |state| {
                try std.testing.expectEqual(@as(usize, initial_window), state.response.?.offset);
                try std.testing.expectEqual(@as(usize, 16384), state.response.?.body.slice().len);
            }
            try std.testing.expectEqual(2, storage.used);
            try std.testing.expectError(error.CapacityExceeded, ctx.createStream(5));
            // No output is runnable until peer flow credit or a control frame arrives.
            try std.testing.expectEqual(@as(c_int, 0), h2.nghttp2_session_want_write(server));
            if (cancel_first) {
                try std.testing.expectEqual(@as(c_int, 0), h2.nghttp2_submit_rst_stream(client, 0, 1, 8)); // CANCEL
                try transfer(client, server);
                try std.testing.expectEqual(1, storage.used);
            }
            try setWindow(client, 65535);
            try transfer(client, server);
            try transfer(server, client);
            try std.testing.expect(!observed.invalid);
            try std.testing.expectEqual(@as(usize, if (cancel_first) initial_window else 16384), observed.bytes[0]);
            try std.testing.expectEqual(@as(usize, 16384), observed.bytes[1]);
            try std.testing.expectEqual([2]usize{ 1, 1 }, observed.closed);
            try std.testing.expectEqual([2]u32{ if (cancel_first) 8 else 0, 0 }, observed.codes);
            try std.testing.expectEqual(0, storage.used);
            try std.testing.expectEqual(0, ctx.active_streams.len);
        }
    }
}

test "H2 response submission failure restores the body and clears its inline provider" {
    var failing = std.testing.FailingAllocator.init(std.testing.allocator, .{});
    var storage = try Storage.init(failing.allocator(), 1);
    defer storage.deinit();
    var owner: u8 = 0;
    var ctx = Context.init(&storage, &owner, undefined, wizdns.platform.compat.dns_resolve.initIp4(.{ 127, 0, 0, 1 }, 1), undefined);
    defer ctx.deinit();
    var callbacks: ?*h2.nghttp2_session_callbacks = null;
    try std.testing.expectEqual(@as(c_int, 0), h2.nghttp2_session_callbacks_new(&callbacks));
    defer h2.nghttp2_session_callbacks_del(callbacks);
    var server: ?*h2.nghttp2_session = null;
    try std.testing.expectEqual(@as(c_int, 0), h2.nghttp2_session_server_new2(&server, callbacks, null, null));
    defer h2.nghttp2_session_del(server);
    const bytes = try std.testing.allocator.dupe(u8, "owned body");
    var body = Body.allocatorOwned(std.testing.allocator, bytes);
    defer body.deinit();
    failing.fail_index = failing.alloc_index;
    failing.resize_fail_index = failing.resize_index;
    const state = try ctx.createStream(0);
    try std.testing.expectError(error.Http2SubmitResponseFailed, doh.h2_response_submit.submitResponseForState(server, state, 200, "application/dns-message", &body));
    try std.testing.expect(body.slice().ptr == bytes.ptr);
    try std.testing.expectEqualStrings("owned body", body.slice());
    try std.testing.expect(state.response == null);
    try std.testing.expectEqual(1, storage.used);
    doh.h2_context.destroyStream(&ctx, state);
    try std.testing.expectEqual(0, storage.used);
    try std.testing.expect(!failing.has_induced_failure);
}

fn retainRequest(ctx: *Context, _: ?*h2.nghttp2_session, _: *Stream, _: []const u8) ![8]u8 {
    const requests: *u8 = @ptrCast(@alignCast(ctx.owner_conn));
    requests.* += 1;
    return @splat('x');
}

test "H2 shared storage exhaustion fails through nghttp2 callbacks and preserves another connection" {
    var failing = std.testing.FailingAllocator.init(std.testing.allocator, .{});
    var storage = try Storage.init(failing.allocator(), 3);
    defer storage.deinit();
    var requests: u8 = 0;
    var ctx = Context.init(&storage, &requests, undefined, wizdns.platform.compat.dns_resolve.initIp4(.{ 127, 0, 0, 1 }, 1), undefined);
    defer ctx.deinit();
    var sibling_owner: u8 = 0;
    var sibling_ctx = Context.init(&storage, &sibling_owner, undefined, ctx.peer_addr, undefined);
    defer sibling_ctx.deinit();
    const sibling = try sibling_ctx.createStream(1);
    try sibling.applyHeader(":method", "POST");
    failing.fail_index = failing.alloc_index;
    failing.resize_fail_index = failing.resize_index;

    var callbacks: ?*h2.nghttp2_session_callbacks = null;
    try std.testing.expectEqual(@as(c_int, 0), h2.nghttp2_session_callbacks_new(&callbacks));
    defer h2.nghttp2_session_callbacks_del(callbacks);
    doh.h2_adapter.install(callbacks, "test.h2.storage", retainRequest, doh.h2_response_submit.submitError, doh.h2_response_submit.resetStream);
    var server: ?*h2.nghttp2_session = null;
    try std.testing.expectEqual(@as(c_int, 0), h2.nghttp2_session_server_new2(&server, callbacks, &ctx, null));
    defer if (server) |session| h2.nghttp2_session_del(session);
    var client_callbacks: ?*h2.nghttp2_session_callbacks = null;
    try std.testing.expectEqual(@as(c_int, 0), h2.nghttp2_session_callbacks_new(&client_callbacks));
    defer h2.nghttp2_session_callbacks_del(client_callbacks);
    var client: ?*h2.nghttp2_session = null;
    try std.testing.expectEqual(@as(c_int, 0), h2.nghttp2_session_client_new2(&client, client_callbacks, null, null));
    defer h2.nghttp2_session_del(client);
    try std.testing.expectEqual(@as(c_int, 0), h2.nghttp2_submit_settings(client, 0, null, 0));
    const headers = [_]h2.nghttp2_nv{ ng.makeNv(":method", "GET"), ng.makeNv(":scheme", "https"), ng.makeNv(":authority", "localhost"), ng.makeNv(":path", "/dns-query") };
    for ([_]i32{ 1, 3, 5 }) |id| {
        try std.testing.expectEqual(id, h2.nghttp2_submit_request2(client, null, &headers, headers.len, null, null));
    }
    var pending: std.ArrayList(u8) = .empty;
    defer pending.deinit(std.testing.allocator);
    try send.fillPendingSendFromNghttp2(std.testing.allocator, &pending, client);
    try std.testing.expectEqual(@as(isize, h2.NGHTTP2_ERR_CALLBACK_FAILURE), h2.nghttp2_session_mem_recv2(server, pending.items.ptr, pending.items.len));
    try std.testing.expectEqual(2, requests);
    try std.testing.expectEqual(3, storage.snapshot().used);
    try std.testing.expectEqual(1, storage.snapshot().rejected);
    h2.nghttp2_session_del(server);
    server = null;
    ctx.deinit();
    try std.testing.expectEqual(1, storage.snapshot().used);
    try std.testing.expectEqual(1, sibling_ctx.active_streams.len);
    try std.testing.expectEqual(@as(?doh.request_types.HttpMethod, .post), sibling.method);
    try std.testing.expect(!failing.has_induced_failure);
}

test "H2 partial first header holds shared storage before any field is decoded" {
    var failing = std.testing.FailingAllocator.init(std.testing.allocator, .{});
    var storage = try Storage.init(failing.allocator(), 1);
    defer storage.deinit();
    var requests: u8 = 0;
    var first = Context.init(&storage, &requests, undefined, wizdns.platform.compat.dns_resolve.initIp4(.{ 127, 0, 0, 1 }, 1), undefined);
    defer first.deinit();
    var second = Context.init(&storage, &requests, undefined, first.peer_addr, undefined);
    defer second.deinit();
    var callbacks: ?*h2.nghttp2_session_callbacks = null;
    try std.testing.expectEqual(@as(c_int, 0), h2.nghttp2_session_callbacks_new(&callbacks));
    defer h2.nghttp2_session_callbacks_del(callbacks);
    doh.h2_adapter.install(callbacks, "test.h2.partial", retainRequest, doh.h2_response_submit.submitError, doh.h2_response_submit.resetStream);
    var server: ?*h2.nghttp2_session = null;
    try std.testing.expectEqual(@as(c_int, 0), h2.nghttp2_session_server_new2(&server, callbacks, &first, null));
    defer if (server) |session| h2.nghttp2_session_del(session);
    failing.fail_index = failing.alloc_index;
    failing.resize_fail_index = failing.resize_index;
    // Start a literal without its name length, so HPACK cannot emit a field yet.
    const prefix = "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n" ++
        "\x00\x00\x00\x04\x00\x00\x00\x00\x00" ++
        "\x00\x00\x0d\x01\x00\x00\x00\x00\x01\x00";
    try std.testing.expectEqual(@as(isize, prefix.len), h2.nghttp2_session_mem_recv2(server, prefix, prefix.len));
    try std.testing.expectEqual(1, storage.snapshot().used);
    try std.testing.expectEqual(1, first.active_streams.len);
    try std.testing.expect(doh.h2_context.getStreamState(server, 1).method == null);
    try std.testing.expectEqual(0, requests);
    var other: ?*h2.nghttp2_session = null;
    try std.testing.expectEqual(@as(c_int, 0), h2.nghttp2_session_server_new2(&other, callbacks, &second, null));
    defer if (other) |session| h2.nghttp2_session_del(session);
    try std.testing.expectEqual(@as(isize, h2.NGHTTP2_ERR_CALLBACK_FAILURE), h2.nghttp2_session_mem_recv2(other, prefix, prefix.len));
    try std.testing.expectEqual(1, storage.snapshot().rejected);
    try std.testing.expectEqual(0, second.active_streams.len);
    const remainder = "\x07:method\x03GET" ++
        "\x00\x00\x18\x09\x04\x00\x00\x00\x01" ++
        "\x87\x04\x0a/dns-query\x01\x09localhost" ++
        "\x00\x00\x00\x01\x05\x00\x00\x00\x01";
    try std.testing.expectEqual(@as(isize, remainder.len), h2.nghttp2_session_mem_recv2(server, remainder, remainder.len));
    try std.testing.expectEqual(@as(?doh.request_types.HttpMethod, .get), doh.h2_context.getStreamState(server, 1).method);
    try std.testing.expectEqual(1, storage.snapshot().used);
    try std.testing.expectEqual(1, requests);
    h2.nghttp2_session_del(other);
    other = null;
    h2.nghttp2_session_del(server);
    server = null;
    first.deinit();
    try std.testing.expectEqual(0, storage.snapshot().used);
    try std.testing.expectEqual(@as(c_int, 0), h2.nghttp2_session_server_new2(&other, callbacks, &second, null));
    try std.testing.expectEqual(@as(isize, prefix.len), h2.nghttp2_session_mem_recv2(other, prefix, prefix.len));
    try std.testing.expectEqual(1, storage.snapshot().used);
    try std.testing.expectEqual(1, requests);
    h2.nghttp2_session_del(other);
    other = null;
    second.deinit();
    try std.testing.expectEqual(0, storage.snapshot().used);
    try std.testing.expect(!failing.has_induced_failure);
}

test "H2 failed error response retires the stream or propagates reset failure" {
    inline for (.{ false, true }) |fail_reset| {
        const Failure = struct {
            fn request(ctx: *Context, _: ?*h2.nghttp2_session, _: *Stream, _: []const u8) ![8]u8 {
                const calls: *u8 = @ptrCast(@alignCast(ctx.owner_conn));
                calls.* += 1;
                return error.OutOfMemory;
            }
            fn submit(_: *Context, _: ?*h2.nghttp2_session, _: i32, _: u16, _: []const u8) !void {
                return error.OutOfMemory;
            }
            fn reset(session: ?*h2.nghttp2_session, id: i32) !void {
                if (fail_reset) return error.OutOfMemory;
                try doh.h2_response_submit.resetStream(session, id);
            }
        };
        var storage = try Storage.init(std.testing.allocator, 1);
        defer storage.deinit();
        var calls: u8 = 0;
        var ctx = Context.init(&storage, &calls, undefined, wizdns.platform.compat.dns_resolve.initIp4(.{ 127, 0, 0, 1 }, 1), undefined);
        defer ctx.deinit();
        var callbacks: ?*h2.nghttp2_session_callbacks = null;
        try std.testing.expectEqual(@as(c_int, 0), h2.nghttp2_session_callbacks_new(&callbacks));
        defer h2.nghttp2_session_callbacks_del(callbacks);
        doh.h2_adapter.install(callbacks, "test.h2.failure", Failure.request, Failure.submit, Failure.reset);
        var server: ?*h2.nghttp2_session = null;
        try std.testing.expectEqual(@as(c_int, 0), h2.nghttp2_session_server_new2(&server, callbacks, &ctx, null));
        defer if (server) |session| h2.nghttp2_session_del(session);
        const request = "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n" ++
            "\x00\x00\x00\x04\x00\x00\x00\x00\x00" ++
            "\x00\x00\x19\x01\x05\x00\x00\x00\x01" ++
            "\x82\x87\x04\x0a/dns-query\x01\x09localhost";
        const result = h2.nghttp2_session_mem_recv2(server, request, request.len);
        try std.testing.expectEqual(1, calls);
        try std.testing.expectEqual(1, storage.snapshot().used);
        if (fail_reset) {
            try std.testing.expectEqual(@as(isize, h2.NGHTTP2_ERR_CALLBACK_FAILURE), result);
        } else {
            try std.testing.expectEqual(@as(isize, request.len), result);
            var pending: std.ArrayList(u8) = .empty;
            defer pending.deinit(std.testing.allocator);
            try send.fillPendingSendFromNghttp2(std.testing.allocator, &pending, server);
            try std.testing.expectEqual(0, storage.snapshot().used);
        }
        h2.nghttp2_session_del(server);
        server = null;
        ctx.deinit();
        try std.testing.expectEqual(0, storage.snapshot().used);
        const reused = try ctx.createStream(3);
        doh.h2_context.destroyStream(&ctx, reused);
        try std.testing.expectEqual(0, storage.snapshot().used);
    }
}
