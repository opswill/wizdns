// resources/source/remote.zig - remote HTTP(S) resource loading and cache integration.
const std = @import("std");
const types = @import("../types.zig");
const logger = @import("../../observability/logger.zig");
const platform = @import("../../platform/mod.zig");
const compat_socket = platform.compat.socket;
const compat_signal = platform.compat.signal;
const compat_net = platform.compat.net;
const dns_resolve = platform.compat.dns_resolve;
const remote_cache = @import("remote_cache.zig");
const remote_http_request = @import("remote_http_request.zig");
const remote_http_response = @import("remote_http_response.zig");
const socks5 = @import("../../transport/socks5/mod.zig");
const transport_io = @import("../../transport/io/stream.zig");
const TLSContext = @import("../../transport/tls/context.zig").TLSContext;
const TLSSession = @import("../../transport/tls/context.zig").TLSSession;

const SCOPE = "resource.source.remote";
const MAX_REDIRECTS: usize = 3;
const ParsedHttpResponse = remote_http_response.ParsedHttpResponse;
const buildHttpRequest = remote_http_request.buildHttpRequest;
const defaultPortForScheme = remote_http_request.defaultPortForScheme;
const resolveRedirectUri = remote_http_request.resolveRedirectUri;

/// Optional controls for manager-driven remote loads.
pub const LoadOptions = struct {
    stop_requested: ?*const std.atomic.Value(bool) = null,
    has_ready_snapshot: bool = false,
};

/// Owns downloaded content and optional validators for a later validated cache commit.
pub const LoadResult = struct {
    content: []u8,
    cache_meta: ?remote_cache.CacheMeta = null,
    not_modified: bool = false,

    pub fn deinit(self: LoadResult, allocator: std.mem.Allocator) void {
        allocator.free(self.content);
        if (self.cache_meta) |meta| meta.deinit(allocator);
    }
};

/// Downloads without replacing the disk cache; the caller validates and commits it.
pub fn load(
    io: std.Io,
    allocator: std.mem.Allocator,
    source: types.RemoteSource,
    timeout_ms: u64,
    resource_name: []const u8,
    proxy_resolver: ?socks5.ProxyAddressResolver,
) !LoadResult {
    return loadWithOptions(io, allocator, source, timeout_ms, resource_name, proxy_resolver, .{});
}

/// Downloads with optional stop signal and in-memory 304 fast path.
pub fn loadWithOptions(
    io: std.Io,
    allocator: std.mem.Allocator,
    source: types.RemoteSource,
    timeout_ms: u64,
    resource_name: []const u8,
    proxy_resolver: ?socks5.ProxyAddressResolver,
    options: LoadOptions,
) !LoadResult {
    logger.info(SCOPE, "Loading remote resource: name={s} proxy={s}", .{
        resource_name,
        if (source.proxy == null) "disabled" else "socks5",
    });

    var meta: ?remote_cache.CacheMeta = null;
    defer if (meta) |m| m.deinit(allocator);

    const uri = std.Uri.parse(source.url) catch |err| {
        logger.err(SCOPE, "Invalid URL for resource: {s}", .{resource_name});
        return err;
    };

    if (defaultPortForScheme(uri.scheme) == null) {
        logger.err(SCOPE, "Unsupported URL scheme for resource: {s}", .{resource_name});
        return error.UnsupportedScheme;
    }

    if (source.cache_path) |cache_dir| {
        if (remote_cache.loadCacheMeta(io, allocator, cache_dir, resource_name, source.url)) |m| {
            meta = m;
        } else |err| {
            if (err == error.OutOfMemory) return err;
        }
    }

    var header_buf: [2]std.http.Header = undefined;
    var header_count: usize = 0;
    if (meta) |m| {
        if (m.etag) |etag| {
            header_buf[header_count] = .{ .name = "If-None-Match", .value = etag };
            header_count += 1;
        }
        if (m.last_modified) |lm| {
            header_buf[header_count] = .{ .name = "If-Modified-Since", .value = lm };
            header_count += 1;
        }
    }
    const extra_headers = header_buf[0..header_count];
    const deadline_ns = compat_net.makeDeadlineNs(timeout_ms);

    const mode: FetchMode = if (source.proxy) |proxy|
        .{ .socks5 = .{ .proxy = proxy, .proxy_resolver = proxy_resolver } }
    else
        .{ .direct = .{ .resolver = proxy_resolver } };
    var download = try downloadHttp(allocator, uri, try remainingTimeoutMs(deadline_ns), extra_headers, mode, options.stop_requested);
    defer download.deinit(allocator);

    if (download.status == .not_modified) {
        const updated_meta: ?remote_cache.CacheMeta = if (download.etag != null or download.last_modified != null) blk: {
            const m: remote_cache.CacheMeta = .{
                .etag = download.etag,
                .last_modified = download.last_modified,
            };
            download.etag = null;
            download.last_modified = null;
            break :blk m;
        } else null;

        if (options.has_ready_snapshot) {
            logger.info(SCOPE, "Not modified (304), keeping in-memory snapshot: {s}", .{resource_name});
            return .{ .content = &.{}, .cache_meta = updated_meta, .not_modified = true };
        }

        if (source.cache_path) |cache_dir| {
            if (remote_cache.loadFromCache(io, allocator, cache_dir, resource_name, source.url)) |cached| {
                logger.info(SCOPE, "Not modified (304), reusing disk cache: {s}", .{resource_name});
                return .{ .content = cached, .cache_meta = updated_meta, .not_modified = true };
            } else |err| {
                if (updated_meta) |m| m.deinit(allocator);
                if (err == error.OutOfMemory) return err;
            }
        } else if (updated_meta) |m| {
            m.deinit(allocator);
        }

        logger.warn(SCOPE, "Server returned 304 without cached body; retrying unconditional GET: {s}", .{resource_name});
        const fallback = try downloadHttp(allocator, uri, try remainingTimeoutMs(deadline_ns), &.{}, mode, options.stop_requested);
        download.deinit(allocator);
        download = fallback;
    }

    if (download.status != .ok) return error.HttpRequestFailed;
    const content = download.body;
    download.body = &.{};

    const cache_meta: remote_cache.CacheMeta = .{ .etag = download.etag, .last_modified = download.last_modified };
    download.etag = null;
    download.last_modified = null;

    logger.info(SCOPE, "Remote resource downloaded: name={s} bytes={d}", .{ resource_name, content.len });
    return .{ .content = content, .cache_meta = cache_meta, .not_modified = false };
}

fn isStopping(stop_requested: ?*const std.atomic.Value(bool)) bool {
    if (compat_signal.shouldStop()) return true;
    if (stop_requested) |flag| return flag.load(.acquire);
    return false;
}

const FetchMode = union(enum) {
    direct: struct {
        resolver: ?socks5.ProxyAddressResolver,
    },
    socks5: struct {
        proxy: types.RemoteProxyConfig,
        proxy_resolver: ?socks5.ProxyAddressResolver,
    },
};

fn sendAllSocket(
    sockfd: compat_socket.socket_t,
    data: []const u8,
    deadline_ns: ?u64,
    stop_requested: ?*const std.atomic.Value(bool),
) !void {
    var off: usize = 0;
    while (off < data.len) {
        if (isStopping(stop_requested)) return error.Interrupted;
        const n = compat_net.send(sockfd, data[off..], 0) catch |err| {
            if (err == error.Interrupted) {
                if (isStopping(stop_requested)) return error.Interrupted;
                continue;
            }
            if (err == error.WouldBlock) {
                try compat_net.waitWritable(sockfd, try compat_net.remainingMs(deadline_ns));
                continue;
            }
            return err;
        };
        if (n == 0) return error.ConnectionClosed;
        off += n;
    }
}

fn sameOrigin(a: std.Uri, b: std.Uri) bool {
    if (!std.ascii.eqlIgnoreCase(a.scheme, b.scheme)) return false;
    const port_a = a.port orelse (defaultPortForScheme(a.scheme) orelse return false);
    const port_b = b.port orelse (defaultPortForScheme(b.scheme) orelse return false);
    if (port_a != port_b) return false;
    const host_a_comp = a.host orelse return false;
    const host_b_comp = b.host orelse return false;
    var buf_a: [512]u8 = undefined;
    var buf_b: [512]u8 = undefined;
    const host_a = host_a_comp.toRaw(&buf_a) catch return false;
    const host_b = host_b_comp.toRaw(&buf_b) catch return false;
    return std.ascii.eqlIgnoreCase(host_a, host_b);
}

fn downloadHttp(
    allocator: std.mem.Allocator,
    uri: std.Uri,
    timeout_ms: u64,
    extra_headers: []const std.http.Header,
    mode: FetchMode,
    stop_requested: ?*const std.atomic.Value(bool),
) !ParsedHttpResponse {
    var current_uri = uri;
    var current_headers = extra_headers;
    var redirect_count: usize = 0;
    var current_uri_text_owned: ?[]u8 = null;
    defer if (current_uri_text_owned) |value| allocator.free(value);
    const deadline_ns = compat_net.makeDeadlineNs(timeout_ms);

    while (true) {
        if (isStopping(stop_requested)) return error.Interrupted;
        const remaining_ms = try remainingTimeoutMs(deadline_ns);

        var response = try fetchHttp(allocator, current_uri, remaining_ms, current_headers, mode, stop_requested);
        defer response.deinit(allocator);

        if (response.status == .moved_permanently or
            response.status == .found or
            response.status == .see_other or
            response.status == .temporary_redirect or
            response.status == .permanent_redirect)
        {
            if (redirect_count >= MAX_REDIRECTS) return error.TooManyHttpRedirects;
            const location = response.location orelse return error.HttpRedirectMissingLocation;
            const next_uri = try resolveRedirectUri(allocator, current_uri, location);
            if (defaultPortForScheme(next_uri.uri.scheme) == null) {
                allocator.free(next_uri.text);
                return error.UnsupportedScheme;
            }
            // Never allow HTTPS -> HTTP downgrade on redirects.
            if (std.ascii.eqlIgnoreCase(current_uri.scheme, "https") and
                std.ascii.eqlIgnoreCase(next_uri.uri.scheme, "http"))
            {
                allocator.free(next_uri.text);
                return error.InsecureRedirect;
            }
            if (!sameOrigin(current_uri, next_uri.uri)) {
                current_headers = &.{};
            }
            current_uri = next_uri.uri;
            if (current_uri_text_owned) |value| allocator.free(value);
            current_uri_text_owned = next_uri.text;
            redirect_count += 1;
            logger.info(SCOPE, "Following remote resource redirect: count={d} status={d}", .{
                redirect_count,
                @backingInt(response.status),
            });
            continue;
        }

        if (response.status != .ok and response.status != .not_modified) {
            logger.err(SCOPE, "HTTP request failed: status={d} reason={s}", .{
                @backingInt(response.status),
                response.status.phrase() orelse "Unknown",
            });
            if (response.status == .too_many_requests) return error.RateLimited;
            const status_code = @backingInt(response.status);
            if (status_code >= 400 and status_code < 500 and status_code != 408) return error.HttpClientError;
            return error.HttpRequestFailed;
        }

        const result = response;
        response.body = &.{};
        response.location = null;
        response.etag = null;
        response.last_modified = null;
        return result;
    }
}

fn fetchHttp(
    allocator: std.mem.Allocator,
    uri: std.Uri,
    timeout_ms: u64,
    extra_headers: []const std.http.Header,
    mode: FetchMode,
    stop_requested: ?*const std.atomic.Value(bool),
) !ParsedHttpResponse {
    const deadline_ns = compat_net.makeDeadlineNs(timeout_ms);
    const host_component = uri.host orelse return error.UriMissingHost;
    var host_buf: [512]u8 = undefined;
    const host_raw = try host_component.toRaw(&host_buf);
    const port = uri.port orelse (defaultPortForScheme(uri.scheme) orelse return error.UnsupportedScheme);

    const sockfd = switch (mode) {
        .direct => |cfg| try connectDirect(allocator, host_raw, port, deadline_ns, cfg.resolver, stop_requested),
        .socks5 => |cfg| blk: {
            if (isStopping(stop_requested)) return error.Interrupted;
            const proxy_cfg = socks5.ProxyConfig{
                .address = cfg.proxy.address,
                .port = cfg.proxy.port,
                .username = cfg.proxy.username,
                .password = cfg.proxy.password,
                .resolver = if (dns_resolve.isIpAddress(cfg.proxy.address)) null else cfg.proxy_resolver,
            };

            const sockfd = if (dns_resolve.isIpAddress(host_raw))
                try socks5.connectViaSocks5(allocator, proxy_cfg, try dns_resolve.parseIpLiteral(host_raw, port), try remainingTimeoutMs(deadline_ns))
            else
                try socks5.connectViaSocks5Host(allocator, proxy_cfg, host_raw, port, try remainingTimeoutMs(deadline_ns));
            break :blk sockfd;
        },
    };
    defer compat_socket.close(sockfd);

    if (std.ascii.eqlIgnoreCase(uri.scheme, "https")) {
        var tls_ctx = try TLSContext.init(allocator, .{
            .server_name = host_raw,
            .min_version = .tls_1_2,
        }, false);
        defer tls_ctx.deinit();

        var tls_session = try TLSSession.init(&tls_ctx, sockfd, host_raw);
        defer tls_session.deinit();
        try transport_io.tlsHandshakeClient(&tls_session, try remainingTimeoutMs(deadline_ns));

        const req = try buildHttpRequest(allocator, uri, host_raw, port, extra_headers);
        defer allocator.free(req);
        try transport_io.tlsWriteAll(&tls_session, req, try remainingTimeoutMs(deadline_ns));

        var tls_read_ctx = remote_http_response.TlsReadContext{
            .tls_session = &tls_session,
            .stop_requested = stop_requested,
        };
        return remote_http_response.read(allocator, .{
            .ctx = &tls_read_ctx,
            .read_fn = remote_http_response.tlsReadSome,
        }, try remainingTimeoutMs(deadline_ns));
    }

    const req = try buildHttpRequest(allocator, uri, host_raw, port, extra_headers);
    defer allocator.free(req);
    try sendAllSocket(sockfd, req, deadline_ns, stop_requested);

    var socket_read_ctx = remote_http_response.SocketReadContext{
        .sockfd = sockfd,
        .stop_requested = stop_requested,
    };
    return remote_http_response.read(allocator, .{
        .ctx = &socket_read_ctx,
        .read_fn = remote_http_response.socketReadSome,
    }, try remainingTimeoutMs(deadline_ns));
}

fn connectDirect(
    allocator: std.mem.Allocator,
    host_raw: []const u8,
    port: u16,
    deadline_ns: ?u64,
    resolver: ?socks5.ProxyAddressResolver,
    stop_requested: ?*const std.atomic.Value(bool),
) !compat_socket.socket_t {
    if (isStopping(stop_requested)) return error.Interrupted;
    const remote_addr = try resolveRemoteAddress(allocator, host_raw, port, resolver);
    const sockfd = try compat_socket.socketNonBlockingCloseOnExec(remote_addr.family(), compat_socket.SOCK.STREAM, compat_socket.IPPROTO.TCP);
    errdefer compat_socket.close(sockfd);
    compat_socket.setTcpNoDelay(sockfd, true) catch {};
    compat_socket.connect(sockfd, remote_addr.sockaddrConst(), remote_addr.getOsSockLen()) catch |err| {
        if (err != error.WouldBlock and err != error.Interrupted) return err;
    };
    try compat_net.waitConnect(sockfd, deadline_ns);
    return sockfd;
}

fn remainingTimeoutMs(deadline_ns: ?u64) !u64 {
    const remaining = try compat_net.remainingMs(deadline_ns);
    return if (remaining < 0) 0 else @intCast(remaining);
}

fn resolveRemoteAddress(
    allocator: std.mem.Allocator,
    host_raw: []const u8,
    port: u16,
    resolver: ?socks5.ProxyAddressResolver,
) !dns_resolve.Address {
    if (dns_resolve.isIpAddress(host_raw)) {
        return dns_resolve.parseIpLiteral(host_raw, port);
    }
    if (resolver) |r| {
        // Direct downloads also use the bootstrap resolver.
        return r.resolve(host_raw, port, allocator);
    }
    return dns_resolve.resolveAddressBlocking(host_raw, port);
}
