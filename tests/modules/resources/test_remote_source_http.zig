// Resources remote source http tests.

const std = @import("std");
const ti = @import("wizdns").internals;

const remote = ti.resources.source.remote;
const remote_cache = ti.resources.source.remote_cache;
const remote_http_response = ti.resources.source.remote_http_response;
const resource_types = @import("wizdns").resources.types;
const dns_resolve = @import("wizdns").platform.compat.dns_resolve;
const ResponseServer = @import("http_response_server.zig").ResponseServer;
const compat_time = @import("wizdns").platform.compat.time;
const tmpdir = @import("../../support/core/tmpdir.zig");
const TEST_TIMEOUT_MS: u64 = 1000;

fn resolveLongRedirect(allocator: std.mem.Allocator) !void {
    const request = ti.resources.source.remote_http_request;
    const base = try std.Uri.parse("https://example.com/lists/current.txt");
    const location = &@as([560]u8, @bitCast(@as([80][7]u8, @splat("nested/".*)))) ++ "next.txt?version=2";
    const resolved = try request.resolveRedirectUri(allocator, base, location);
    defer allocator.free(resolved.text);
    try std.testing.expectEqualStrings("https://example.com/lists/" ++ location, resolved.text);
    try std.testing.expectEqualStrings("/lists/" ++ &@as([560]u8, @bitCast(@as([80][7]u8, @splat("nested/".*)))) ++ "next.txt", resolved.uri.path.percent_encoded);

    var raw_base = base;
    raw_base.path = .{ .raw = &@as([400]u8, @bitCast(@as([80][5]u8, @splat("/a b/".*)))) ++ "old.txt" };
    const raw_resolved = try request.resolveRedirectUri(allocator, raw_base, "next.txt");
    defer allocator.free(raw_resolved.text);
    try std.testing.expectEqualStrings("https://example.com" ++ &@as([560]u8, @bitCast(@as([80][7]u8, @splat("/a%20b/".*)))) ++ "next.txt", raw_resolved.text);
}

test "resources.remote: long relative redirects and allocation rollback" {
    try std.testing.checkAllAllocationFailures(std.testing.allocator, resolveLongRedirect, .{});
}

test "resources.remote: IPv6 resource URI produces a single bracket pair in Host" {
    for ([_][]const u8{ "http://[::1]:8080/list", "https://[::1]:8443/list" }) |url| {
        const uri = try std.Uri.parse(url);
        var host_buf: [256]u8 = undefined;
        const host = try uri.host.?.toRaw(&host_buf);
        const request = try ti.resources.source.remote_http_request.buildHttpRequest(std.testing.allocator, uri, host, uri.port.?, &.{});
        defer std.testing.allocator.free(request);
        const expected = try std.testing.allocator.print("Host: [::1]:{d}\r\n", .{uri.port.?});
        defer std.testing.allocator.free(expected);
        try std.testing.expect(std.mem.find(u8, request, expected) != null);
    }
}

fn buildRequestWithAllocationFailures(allocator: std.mem.Allocator) !void {
    const uri = try std.Uri.parse("https://example.com:8443/lists/current.txt?v=2");
    const etag = &@as([2048]u8, @splat('x'));
    const request = try ti.resources.source.remote_http_request.buildHttpRequest(allocator, uri, "example.com", 8443, &.{
        .{ .name = "If-None-Match", .value = etag },
        .{ .name = "If-Modified-Since", .value = "Mon, 07 Sep 2026 00:00:00 GMT" },
    });
    defer allocator.free(request);
    try std.testing.expectEqualStrings(
        "GET /lists/current.txt?v=2 HTTP/1.1\r\nHost: example.com:8443\r\n" ++
            "Connection: close\r\nAccept-Encoding: identity\r\nUser-Agent: wizdns-resource-fetch/1\r\n" ++
            "If-None-Match: " ++ etag ++ "\r\n" ++
            "If-Modified-Since: Mon, 07 Sep 2026 00:00:00 GMT\r\n\r\n",
        request,
    );
}

test "resources.remote: request allocation failures preserve OutOfMemory and release buffers" {
    try std.testing.checkAllAllocationFailures(std.testing.allocator, buildRequestWithAllocationFailures, .{});
}

const SliceReader = struct {
    data: []const u8,
    offset: usize = 0,

    fn read(ctx: *anyopaque, buf: []u8, _: ?u64) anyerror!usize {
        const self: *SliceReader = @ptrCast(@alignCast(ctx));
        const count = @min(buf.len, self.data.len - self.offset);
        @memcpy(buf[0..count], self.data[self.offset .. self.offset + count]);
        self.offset += count;
        return count;
    }
};

const DelayedReader = struct {
    delayed: bool = false,

    fn read(ctx: *anyopaque, buf: []u8, _: ?u64) anyerror!usize {
        const self: *DelayedReader = @ptrCast(@alignCast(ctx));
        if (self.delayed) return 0;
        self.delayed = true;
        compat_time.sleepNs(5 * std.time.ns_per_ms);
        buf[0] = 'x';
        return 1;
    }
};

const FixedResolver = struct {
    addr: [4]u8,

    fn asResolver(self: *@This()) ti.transport.socks5.ProxyAddressResolver {
        return .{
            .ptr = self,
            .vtable = &.{
                .resolve = resolve,
            },
        };
    }

    fn resolve(ptr: *anyopaque, hostname: []const u8, port: u16, _: std.mem.Allocator) anyerror!dns_resolve.Address {
        const self: *FixedResolver = @ptrCast(@alignCast(ptr));
        if (!std.mem.eql(u8, hostname, "resolver.test")) return error.UnknownHostName;
        return dns_resolve.initIp4(self.addr, port);
    }
};

test "resources.remote: content-length body completes before peer closes" {
    const allocator = std.testing.allocator;

    const body = "cached.example\n";
    const response = "HTTP/1.1 200 OK\r\nContent-Length: 15\r\nConnection: close\r\n\r\n" ++ body;
    const responses = [_][]const u8{response};
    const delays = [_]?u64{null};

    var server = try ResponseServer.init(std.testing.allocator, responses[0..], delays[0..], null);
    defer server.deinit() catch |err| std.debug.panic("resource HTTP fixture failed: {t}", .{err});

    const url = try allocator.print("http://127.0.0.1:{d}/content-length", .{server.port});
    defer allocator.free(url);

    const content = try remote.load(
        std.testing.io,
        allocator,
        resource_types.RemoteSource{
            .url = url,
            .timeout = "1s",
            .update_interval = "0",
        },
        TEST_TIMEOUT_MS,
        "remote-content-length",
        null,
    );
    defer content.deinit(allocator);

    try std.testing.expectEqualStrings(body, content.content);
}

test "resources.remote: informational response is followed by final response" {
    const allocator = std.testing.allocator;
    const response =
        "HTTP/1.1 103 Early Hints\r\nLink: </list>; rel=preload\r\n\r\n" ++
        "HTTP/1.1 200 OK\r\nContent-Length: 13\r\nConnection: close\r\n\r\n" ++
        "interim.test\n";
    const responses = [_][]const u8{response};
    const delays = [_]?u64{0};
    var server = try ResponseServer.init(std.testing.allocator, &responses, &delays, null);
    defer server.deinit() catch |err| std.debug.panic("resource HTTP fixture failed: {t}", .{err});

    const url = try allocator.print("http://127.0.0.1:{d}/interim", .{server.port});
    defer allocator.free(url);
    const content = try remote.load(
        std.testing.io,
        allocator,
        .{ .url = url, .timeout = "1s", .update_interval = "0" },
        TEST_TIMEOUT_MS,
        "remote-interim",
        null,
    );
    defer content.deinit(allocator);
    try std.testing.expectEqualStrings("interim.test\n", content.content);
}

test "resources.remote: oversized content-length is rejected before reading body" {
    const response = try std.testing.allocator.print("HTTP/1.1 200 OK\r\nContent-Length: {d}\r\nConnection: close\r\n\r\n", .{ti.resources.source.limits.MAX_CONTENT_BYTES + 1});
    defer std.testing.allocator.free(response);
    const responses = [_][]const u8{response};
    const delays = [_]?u64{0};
    var server = try ResponseServer.init(std.testing.allocator, &responses, &delays, null);
    defer server.deinit() catch |err| std.debug.panic("resource HTTP fixture failed: {t}", .{err});

    const url = try std.testing.allocator.print("http://127.0.0.1:{d}/oversized", .{server.port});
    defer std.testing.allocator.free(url);
    try std.testing.expectError(error.ResponseBodyTooLarge, remote.load(
        std.testing.io,
        std.testing.allocator,
        .{ .url = url, .timeout = "1s", .update_interval = "0" },
        TEST_TIMEOUT_MS,
        "remote-oversized",
        null,
    ));
}

test "resources.remote: header ending after limit is rejected" {
    const allocator = std.testing.allocator;
    const header_value = try allocator.alloc(u8, @import("wizdns").wire.http1.MAX_HEADER_BYTES);
    defer allocator.free(header_value);
    @memset(header_value, 'a');
    const response = try allocator.print(
        "HTTP/1.1 200 OK\r\nX-Large: {s}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
        .{header_value},
    );
    defer allocator.free(response);
    const responses = [_][]const u8{response};
    const delays = [_]?u64{0};
    var server = try ResponseServer.init(std.testing.allocator, &responses, &delays, null);
    defer server.deinit() catch |err| std.debug.panic("resource HTTP fixture failed: {t}", .{err});

    const url = try allocator.print("http://127.0.0.1:{d}/oversized-header", .{server.port});
    defer allocator.free(url);
    try std.testing.expectError(error.ResponseHeadersTooLarge, remote.load(
        std.testing.io,
        allocator,
        .{ .url = url, .timeout = "1s", .update_interval = "0" },
        TEST_TIMEOUT_MS,
        "remote-oversized-header",
        null,
    ));
}

fn readResponseWithHeaders(allocator: std.mem.Allocator) !void {
    const response =
        "HTTP/1.1 200 OK\r\n" ++
        "Location: /next\r\n" ++
        "ETag: \"v1\"\r\n" ++
        "Last-Modified: Tue, 15 Apr 2026 12:00:00 GMT\r\n" ++
        "Content-Length: 0\r\n\r\n";
    var reader = SliceReader{ .data = response };
    var parsed = try remote_http_response.read(
        allocator,
        .{ .ctx = &reader, .read_fn = SliceReader.read },
        TEST_TIMEOUT_MS,
    );
    defer parsed.deinit(allocator);
    try std.testing.expectEqualStrings("/next", parsed.location.?);
    try std.testing.expectEqualStrings("\"v1\"", parsed.etag.?);
    try std.testing.expectEqualStrings("Tue, 15 Apr 2026 12:00:00 GMT", parsed.last_modified.?);
}

test "resources.remote: partial response header allocation is rolled back" {
    try std.testing.checkAllAllocationFailures(std.testing.allocator, readResponseWithHeaders, .{});
}

test "resources.remote: response reader enforces total timeout while data arrives" {
    var reader = DelayedReader{};
    try std.testing.expectError(error.Timeout, remote_http_response.read(
        std.testing.allocator,
        .{ .ctx = &reader, .read_fn = DelayedReader.read },
        1,
    ));
}

test "resources.remote: direct download uses injected resolver for hostname" {
    const allocator = std.testing.allocator;

    const body = "resolver.example\n";
    const response = "HTTP/1.1 200 OK\r\nContent-Length: 17\r\nConnection: close\r\n\r\n" ++ body;
    const responses = [_][]const u8{response};
    const delays = [_]?u64{0};

    var server = try ResponseServer.init(std.testing.allocator, responses[0..], delays[0..], null);
    defer server.deinit() catch |err| std.debug.panic("resource HTTP fixture failed: {t}", .{err});

    const url = try allocator.print("http://resolver.test:{d}/resolved", .{server.port});
    defer allocator.free(url);

    var resolver = FixedResolver{ .addr = .{ 127, 0, 0, 1 } };
    const content = try remote.load(
        std.testing.io,
        allocator,
        resource_types.RemoteSource{
            .url = url,
            .timeout = "1s",
            .update_interval = "0",
        },
        TEST_TIMEOUT_MS,
        "remote-injected-resolver",
        resolver.asResolver(),
    );
    defer content.deinit(allocator);

    try std.testing.expectEqualStrings(body, content.content);
}

test "resources.remote: cache metadata out of memory stops before download" {
    const allocator = std.testing.allocator;
    var tmp = tmpdir.Tmp.init();
    defer tmp.deinit();

    const cache_dir = try tmp.rootPathAlloc(allocator);
    defer allocator.free(cache_dir);
    const url = "http://unresolved.test/list.txt";
    const resource_name = "remote-meta-oom";
    try remote_cache.save(std.testing.io, allocator, cache_dir, resource_name, url, "cached.example\n", "etag", null);

    var failing = std.testing.FailingAllocator.init(allocator, .{ .fail_index = 0 });
    var resolver = FixedResolver{ .addr = .{ 127, 0, 0, 1 } };
    try std.testing.expectError(error.OutOfMemory, remote.load(
        std.testing.io,
        failing.allocator(),
        .{
            .url = url,
            .cache_path = cache_dir,
            .timeout = "1s",
            .update_interval = "0",
        },
        TEST_TIMEOUT_MS,
        resource_name,
        resolver.asResolver(),
    ));
}

test "resources.remote: chunked body completes before peer closes" {
    const allocator = std.testing.allocator;

    const chunked_response =
        "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n" ++
        "6\r\nfresh.\r\n" ++
        "7\r\nexample\r\n" ++
        "1\r\n\n\r\n" ++
        "0\r\n\r\n";
    const chunked_responses = [_][]const u8{chunked_response};
    const body_delays = [_]?u64{null};
    var server = try ResponseServer.init(std.testing.allocator, chunked_responses[0..], body_delays[0..], null);
    defer server.deinit() catch |err| std.debug.panic("resource HTTP fixture failed: {t}", .{err});

    const url = try allocator.print("http://127.0.0.1:{d}/chunked", .{server.port});
    defer allocator.free(url);

    const content = try remote.load(
        std.testing.io,
        allocator,
        resource_types.RemoteSource{
            .url = url,
            .timeout = "1s",
            .update_interval = "0",
        },
        TEST_TIMEOUT_MS,
        "remote-chunked",
        null,
    );
    defer content.deinit(allocator);

    try std.testing.expectEqualStrings("fresh.example\n", content.content);
}

test "resources.remote: redirect with close-delimited empty body follows relative location" {
    const allocator = std.testing.allocator;

    const redirect_response =
        "HTTP/1.1 302 Found\r\n" ++
        "Location: /final/data.srs\r\n" ++
        "Connection: close\r\n\r\n";
    const final_response =
        "HTTP/1.1 200 OK\r\n" ++
        "Content-Length: 14\r\n" ++
        "Connection: close\r\n\r\n" ++
        "redirect.ok\nxx";
    const responses = [_][]const u8{ redirect_response, final_response };
    const delays = [_]?u64{ 0, 0 };

    var server = try ResponseServer.init(std.testing.allocator, responses[0..], delays[0..], null);
    defer server.deinit() catch |err| std.debug.panic("resource HTTP fixture failed: {t}", .{err});

    const url = try allocator.print("http://127.0.0.1:{d}/redirect/start", .{server.port});
    defer allocator.free(url);

    const content = try remote.load(
        std.testing.io,
        allocator,
        resource_types.RemoteSource{
            .url = url,
            .timeout = "1s",
            .update_interval = "0",
        },
        TEST_TIMEOUT_MS,
        "remote-redirect-close-delimited",
        null,
    );
    defer content.deinit(allocator);

    try std.testing.expectEqualStrings("redirect.ok\nxx", content.content);
}

test "resources.remote: redirects share one download timeout" {
    const allocator = std.testing.allocator;
    const redirect_response =
        "HTTP/1.1 302 Found\r\n" ++
        "Location: /final\r\n" ++
        "Connection: close\r\n\r\n";
    const final_response =
        "HTTP/1.1 200 OK\r\n" ++
        "Connection: close\r\n\r\n" ++
        "late.example\n";
    const responses = [_][]const u8{ redirect_response, final_response };
    const delays = [_]?u64{ 700, 700 };

    var server = try ResponseServer.init(std.testing.allocator, &responses, &delays, null);
    defer server.deinit() catch |err| std.debug.panic("resource HTTP fixture failed: {t}", .{err});

    const url = try allocator.print("http://127.0.0.1:{d}/redirect-timeout", .{server.port});
    defer allocator.free(url);
    try std.testing.expectError(error.Timeout, remote.load(
        std.testing.io,
        allocator,
        .{ .url = url, .timeout = "1s", .update_interval = "0" },
        TEST_TIMEOUT_MS,
        "remote-redirect-timeout",
        null,
    ));
}

test "resources.remote: redirect to hostname requires bootstrap even from a literal IP" {
    const response = "HTTP/1.1 302 Found\r\nLocation: http://localhost:80/data\r\nConnection: close\r\n\r\n";
    const responses = [_][]const u8{response};
    const delays = [_]?u64{0};
    var server = try ResponseServer.init(std.testing.allocator, &responses, &delays, null);
    defer server.deinit() catch |err| std.debug.panic("resource HTTP fixture failed: {t}", .{err});

    const url = try std.testing.allocator.print("http://127.0.0.1:{d}/redirect", .{server.port});
    defer std.testing.allocator.free(url);
    try std.testing.expectError(error.MissingBootstrapResolver, remote.load(
        std.testing.io,
        std.testing.allocator,
        .{ .url = url, .timeout = "1s", .update_interval = "0" },
        TEST_TIMEOUT_MS,
        "remote-redirect-bootstrap",
        null,
    ));
}

test "resources.remote: redirect rejects non-http scheme even with explicit port" {
    const response = "HTTP/1.1 302 Found\r\nLocation: ftp://127.0.0.1:21/data\r\nConnection: close\r\n\r\n";
    const responses = [_][]const u8{response};
    const delays = [_]?u64{0};
    var server = try ResponseServer.init(std.testing.allocator, &responses, &delays, null);
    defer server.deinit() catch |err| std.debug.panic("resource HTTP fixture failed: {t}", .{err});

    const url = try std.testing.allocator.print("http://127.0.0.1:{d}/redirect", .{server.port});
    defer std.testing.allocator.free(url);
    try std.testing.expectError(error.UnsupportedScheme, remote.load(
        std.testing.io,
        std.testing.allocator,
        .{ .url = url, .timeout = "1s", .update_interval = "0" },
        TEST_TIMEOUT_MS,
        "remote-redirect-scheme",
        null,
    ));
}

test "resources.remote: 304 reuses cache without waiting for close" {
    const allocator = std.testing.allocator;
    var tmp = tmpdir.Tmp.init();
    defer tmp.deinit();

    const cache_dir = try tmp.rootPathAlloc(allocator);
    defer allocator.free(cache_dir);

    const first_response =
        "HTTP/1.1 200 OK\r\n" ++
        "Content-Length: 15\r\n" ++
        "ETag: \"v1\"\r\n" ++
        "Last-Modified: Tue, 15 Apr 2026 12:00:00 GMT\r\n" ++
        "Connection: close\r\n\r\n" ++
        "cached.example\n";
    const second_response =
        "HTTP/1.1 304 Not Modified\r\n" ++
        "ETag: \"v1\"\r\n" ++
        "Last-Modified: Tue, 15 Apr 2026 12:00:00 GMT\r\n" ++
        "Connection: close\r\n\r\n";
    const responses = [_][]const u8{ first_response, second_response };
    const delays = [_]?u64{ 0, null };

    var server = try ResponseServer.init(std.testing.allocator, responses[0..], delays[0..], null);
    defer server.deinit() catch |err| std.debug.panic("resource HTTP fixture failed: {t}", .{err});

    const url = try allocator.print("http://127.0.0.1:{d}/cached", .{server.port});
    defer allocator.free(url);

    const source = resource_types.RemoteSource{
        .url = url,
        .timeout = "1s",
        .cache_path = cache_dir,
        .update_interval = "0",
    };

    const first_content = try remote.load(std.testing.io, allocator, source, TEST_TIMEOUT_MS, "remote-304", null);
    defer first_content.deinit(allocator);
    try std.testing.expectEqualStrings("cached.example\n", first_content.content);

    const validators = first_content.cache_meta.?;
    try remote_cache.save(std.testing.io, allocator, cache_dir, "remote-304", url, first_content.content, validators.etag, validators.last_modified);
    const second_content = try remote.load(std.testing.io, allocator, source, TEST_TIMEOUT_MS, "remote-304", null);
    defer second_content.deinit(allocator);

    try std.testing.expectEqualStrings("cached.example\n", second_content.content);
}

test "resources.remote: repeated 304 without cache fails without leaking response fields" {
    const allocator = std.testing.allocator;
    const not_modified =
        "HTTP/1.1 304 Not Modified\r\n" ++
        "ETag: \"unexpected\"\r\n" ++
        "Last-Modified: Tue, 15 Apr 2026 12:00:00 GMT\r\n" ++
        "Connection: close\r\n\r\n";
    const responses = [_][]const u8{ not_modified, not_modified };
    const delays = [_]?u64{ 0, 0 };

    var server = try ResponseServer.init(std.testing.allocator, &responses, &delays, null);
    defer server.deinit() catch |err| std.debug.panic("resource HTTP fixture failed: {t}", .{err});

    const url = try allocator.print("http://127.0.0.1:{d}/unconditional-304", .{server.port});
    defer allocator.free(url);

    try std.testing.expectError(error.HttpRequestFailed, remote.load(
        std.testing.io,
        allocator,
        .{ .url = url, .timeout = "1s", .update_interval = "0" },
        TEST_TIMEOUT_MS,
        "remote-unconditional-304",
        null,
    ));
}

test "resources.remote: unconditional fallback shares the download timeout" {
    const allocator = std.testing.allocator;
    const redirect =
        "HTTP/1.1 302 Found\r\n" ++
        "Location: /conditional\r\n" ++
        "Connection: close\r\n\r\n";
    const not_modified =
        "HTTP/1.1 304 Not Modified\r\n" ++
        "Connection: close\r\n\r\n";
    const fallback =
        "HTTP/1.1 200 OK\r\n" ++
        "Connection: close\r\n\r\n" ++
        "late.example\n";
    const responses = [_][]const u8{ redirect, not_modified, fallback };
    const delays = [_]?u64{ 700, 0, 700 };

    var server = try ResponseServer.init(std.testing.allocator, &responses, &delays, null);
    defer server.deinit() catch |err| std.debug.panic("resource HTTP fixture failed: {t}", .{err});

    const url = try allocator.print("http://127.0.0.1:{d}/start", .{server.port});
    defer allocator.free(url);
    try std.testing.expectError(error.Timeout, remote.load(
        std.testing.io,
        allocator,
        .{ .url = url, .timeout = "1s", .update_interval = "0" },
        TEST_TIMEOUT_MS,
        "remote-fallback-timeout",
        null,
    ));
}

test "resources.remote: missing cache after 304 publishes fallback content and validators" {
    const allocator = std.testing.allocator;
    var tmp = tmpdir.Tmp.init();
    defer tmp.deinit();
    const cache_dir = try tmp.rootPathAlloc(allocator);
    defer allocator.free(cache_dir);
    const responses = [_][]const u8{
        "HTTP/1.1 304 Not Modified\r\nETag: old\r\nConnection: close\r\n\r\n",
        "HTTP/1.1 200 OK\r\nContent-Length: 14\r\nETag: new\r\nLast-Modified: Mon, 07 Sep 2026 00:00:00 GMT\r\nConnection: close\r\n\r\nfresh.example\n",
    };
    var server = try ResponseServer.init(std.testing.allocator, &responses, &.{ 0, 0 }, null);
    defer server.deinit() catch |err| std.debug.panic("resource HTTP fixture failed: {t}", .{err});
    const url = try allocator.print("http://127.0.0.1:{d}/fallback", .{server.port});
    defer allocator.free(url);
    var manager = try @import("wizdns").resources.ResourceManager.init(std.testing.io, allocator, null);
    defer manager.deinit();
    try manager.addResource(.{
        .name = "fallback",
        .type = .remote,
        .format = .domain_list,
        .source = .{ .remote = .{
            .url = url,
            .cache_path = cache_dir,
            .timeout = "1s",
            .update_interval = "0",
        } },
    });
    try std.testing.expect(try manager.isDomainInResource("fallback", "fresh.example"));
    const cached = try remote_cache.loadFromCache(std.testing.io, allocator, cache_dir, "fallback", url);
    defer allocator.free(cached);
    try std.testing.expectEqualStrings("fresh.example\n", cached);
    const meta = try remote_cache.loadCacheMeta(std.testing.io, allocator, cache_dir, "fallback", url);
    defer meta.deinit(allocator);
    try std.testing.expectEqualStrings("new", meta.etag.?);
    try std.testing.expectEqualStrings("Mon, 07 Sep 2026 00:00:00 GMT", meta.last_modified.?);
}
