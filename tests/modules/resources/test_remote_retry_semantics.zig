// Resources remote retry semantics tests.

const std = @import("std");
const wizdns = @import("wizdns");

const resources = wizdns.resources;
const resource_types = wizdns.resources.types;
const ResponseServer = @import("http_response_server.zig").ResponseServer;

test "resource.content_loader: allocation failure does not enter retry waiting" {
    const loader = wizdns.internals.resources.content_loader;
    const resource = try resource_types.Resource.init(std.testing.allocator, .{
        .name = "oom-download",
        .type = .remote,
        .format = .domain_list,
        .source = .{ .remote = .{
            .url = "https://example.com/list",
            .cache_path = "unused-oom-cache",
            .retry = 3,
        } },
    });
    defer resource.deinit();
    const Callbacks = struct {
        fn wait(ctx: *anyopaque, _: i32) bool {
            const count: *usize = @ptrCast(@alignCast(ctx));
            count.* += 1;
            return true;
        }
        fn stopping(_: *anyopaque) bool {
            return false;
        }
    };
    var waits: usize = 0;
    var stop = std.atomic.Value(bool).init(false);
    var failing = std.testing.FailingAllocator.init(std.testing.allocator, .{ .fail_index = 0 });
    try std.testing.expectError(error.OutOfMemory, loader.loadContent(.{
        .io = std.testing.io,
        .allocator = failing.allocator(),
        .stop_requested = &stop,
        .bootstrap_proxy_resolver = null,
        .callback_ctx = &waits,
        .waitForWakeOrTimeout = Callbacks.wait,
        .isShuttingDown = Callbacks.stopping,
    }, resource, true, false));
    try std.testing.expectEqual(@as(usize, 0), waits);
}

test "resource.manager: invalid chunked response skips configured retries" {
    const allocator = std.testing.allocator;
    var attempts = std.atomic.Value(usize).init(0);
    const responses: [4][]const u8 = @splat("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\nz\r\n");
    var server = try ResponseServer.init(allocator, &responses, &.{ 0, 0, 0, 0 }, &attempts);
    defer server.deinit() catch |err| std.debug.panic("resource HTTP fixture failed: {t}", .{err});
    const url = try allocator.print("http://127.0.0.1:{d}/invalid", .{server.port});
    defer allocator.free(url);
    var mgr = try resources.ResourceManager.init(std.testing.io, allocator, null);
    defer mgr.deinit();
    try std.testing.expectError(error.InvalidChunkedBody, mgr.addResource(.{
        .name = "invalid-chunked",
        .type = .remote,
        .format = .domain_list,
        .source = .{ .remote = .{ .url = url, .retry = 3, .timeout = "1s", .update_interval = "0" } },
    }));
    try std.testing.expectEqual(@as(usize, 1), attempts.load(.monotonic));
}

test "resource.manager: retry zero still performs first remote download attempt" {
    const allocator = std.testing.allocator;

    var mgr = try resources.ResourceManager.init(std.testing.io, allocator, null);
    defer mgr.deinit();

    const cfg = resource_types.ResourceConfig{
        .name = "invalid-remote-no-retry",
        .type = .remote,
        .format = .domain_list,
        .source = .{ .remote = .{
            .url = "ftp://example.com/ad-domains.txt",
            .retry = 0,
        } },
    };

    try std.testing.expectError(error.UnsupportedScheme, mgr.addResource(cfg));
}

test "resource.manager: 429 skips configured immediate retries" {
    const allocator = std.testing.allocator;

    var attempts = std.atomic.Value(usize).init(0);
    const responses: [4][]const u8 = @splat("HTTP/1.1 429 Too Many Requests\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
    var server = try ResponseServer.init(allocator, &responses, &.{ 0, 0, 0, 0 }, &attempts);
    defer server.deinit() catch |err| std.debug.panic("resource HTTP fixture failed: {t}", .{err});

    const url = try allocator.print("http://127.0.0.1:{d}/limited.txt", .{server.port});
    defer allocator.free(url);

    var mgr = try resources.ResourceManager.init(std.testing.io, allocator, null);
    defer mgr.deinit();

    const cfg = resource_types.ResourceConfig{
        .name = "rate-limited-remote",
        .type = .remote,
        .format = .domain_list,
        .source = .{ .remote = .{
            .url = url,
            .retry = 3,
            .timeout = "1s",
            .update_interval = "0",
        } },
    };

    try std.testing.expectError(error.RateLimited, mgr.addResource(cfg));
    try std.testing.expectEqual(@as(usize, 1), attempts.load(.monotonic));
}

test "resource.manager: permanent HTTP client errors skip configured retries" {
    const allocator = std.testing.allocator;

    var attempts = std.atomic.Value(usize).init(0);
    const responses: [4][]const u8 = @splat("HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
    var server = try ResponseServer.init(allocator, &responses, &.{ 0, 0, 0, 0 }, &attempts);
    defer server.deinit() catch |err| std.debug.panic("resource HTTP fixture failed: {t}", .{err});

    const url = try allocator.print("http://127.0.0.1:{d}/missing.txt", .{server.port});
    defer allocator.free(url);

    var mgr = try resources.ResourceManager.init(std.testing.io, allocator, null);
    defer mgr.deinit();

    try std.testing.expectError(error.HttpClientError, mgr.addResource(.{
        .name = "missing-remote",
        .type = .remote,
        .format = .domain_list,
        .source = .{ .remote = .{
            .url = url,
            .retry = 3,
            .timeout = "1s",
            .update_interval = "0",
        } },
    }));
    try std.testing.expectEqual(@as(usize, 1), attempts.load(.monotonic));
}

test "resource.manager: permanent remote response errors skip configured retries" {
    const allocator = std.testing.allocator;

    var attempts = std.atomic.Value(usize).init(0);
    const response = try allocator.print("HTTP/1.1 200 OK\r\nContent-Length: {d}\r\nConnection: close\r\n\r\n", .{wizdns.internals.resources.source.limits.MAX_CONTENT_BYTES + 1});
    defer allocator.free(response);
    const responses: [4][]const u8 = @splat(response);
    var server = try ResponseServer.init(allocator, &responses, &.{ 0, 0, 0, 0 }, &attempts);
    defer server.deinit() catch |err| std.debug.panic("resource HTTP fixture failed: {t}", .{err});

    const url = try allocator.print("http://127.0.0.1:{d}/oversized.txt", .{server.port});
    defer allocator.free(url);

    var mgr = try resources.ResourceManager.init(std.testing.io, allocator, null);
    defer mgr.deinit();

    const cfg = resource_types.ResourceConfig{
        .name = "oversized-remote",
        .type = .remote,
        .format = .domain_list,
        .source = .{ .remote = .{
            .url = url,
            .retry = 3,
            .timeout = "1s",
            .update_interval = "0",
        } },
    };

    try std.testing.expectError(error.ResponseBodyTooLarge, mgr.addResource(cfg));
    try std.testing.expectEqual(@as(usize, 1), attempts.load(.monotonic));
}

test "resource.remote: logs identify the resource without exposing request or redirect URLs" {
    const tmpdir = @import("../../support/core/tmpdir.zig");
    const logger = wizdns.observability.logger;
    const allocator = std.testing.allocator;
    var dir = tmpdir.Tmp.init();
    defer dir.deinit();
    const path = try dir.pathAlloc(allocator, "remote.log");
    defer allocator.free(path);

    var attempts = std.atomic.Value(usize).init(0);
    const responses = [_][]const u8{
        "HTTP/1.1 302 Found\r\nLocation: /redirect-token\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
        "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
    };
    var server = try ResponseServer.init(allocator, &responses, &.{ 0, 0 }, &attempts);
    defer server.deinit() catch |err| std.debug.panic("resource HTTP fixture failed: {t}", .{err});
    const url = try allocator.print("http://127.0.0.1:{d}/list?key=request-token", .{server.port});
    defer allocator.free(url);
    {
        try logger.init(std.testing.io, allocator, .debug, path, null);
        defer logger.deinit();
        const result = try wizdns.internals.resources.source.remote.load(std.testing.io, allocator, .{ .url = url }, 2000, "sample-list", null);
        defer result.deinit(allocator);
        try std.testing.expectEqualStrings("ok", result.content);
    }
    const log = try dir.dir().readFileAlloc(std.testing.io, "remote.log", allocator, .limited(16384));
    defer allocator.free(log);
    try std.testing.expect(std.mem.find(u8, log, "request-token") == null);
    try std.testing.expect(std.mem.find(u8, log, "redirect-token") == null);
    try std.testing.expect(std.mem.find(u8, log, "sample-list") != null);
    try std.testing.expect(std.mem.find(u8, log, "status=302") != null);
}
