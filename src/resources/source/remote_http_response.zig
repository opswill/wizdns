// HTTP response reader and parser for remote resource downloads.

const std = @import("std");
const platform = @import("../../platform/mod.zig");
const compat_signal = platform.compat.signal;
const compat_socket = platform.compat.socket;
const compat_net = platform.compat.net;
const http1_wire = @import("../../wire/http1.zig");
const TLSSession = @import("../../transport/tls/context.zig").TLSSession;
const source_limits = @import("limits.zig");

const ResponseBodyMode = union(enum) {
    none,
    content_length: usize,
    chunked,
    close_delimited,
};

const ParsedResponseHead = struct {
    status: std.http.Status,
    body_mode: ResponseBodyMode,
    location: ?[]u8,
    etag: ?[]u8,
    last_modified: ?[]u8,

    fn deinit(self: *ParsedResponseHead, allocator: std.mem.Allocator) void {
        if (self.location) |value| allocator.free(value);
        if (self.etag) |value| allocator.free(value);
        if (self.last_modified) |value| allocator.free(value);
    }
};

pub const ParsedHttpResponse = struct {
    status: std.http.Status,
    body: []u8,
    location: ?[]u8,
    etag: ?[]u8,
    last_modified: ?[]u8,

    pub fn deinit(self: *ParsedHttpResponse, allocator: std.mem.Allocator) void {
        allocator.free(self.body);
        if (self.location) |value| allocator.free(value);
        if (self.etag) |value| allocator.free(value);
        if (self.last_modified) |value| allocator.free(value);
    }
};

pub const Reader = struct {
    ctx: *anyopaque,
    read_fn: *const fn (*anyopaque, []u8, ?u64) anyerror!usize,

    fn readSome(self: *const Reader, buf: []u8, deadline_ns: ?u64) !usize {
        return self.read_fn(self.ctx, buf, deadline_ns);
    }
};

pub const SocketReadContext = struct {
    sockfd: compat_socket.socket_t,
    stop_requested: ?*const std.atomic.Value(bool) = null,
};

pub const TlsReadContext = struct {
    tls_session: *TLSSession,
    stop_requested: ?*const std.atomic.Value(bool) = null,
};

fn isStopping(stop_requested: ?*const std.atomic.Value(bool)) bool {
    if (compat_signal.shouldStop()) return true;
    if (stop_requested) |flag| return flag.load(.acquire);
    return false;
}

pub fn socketReadSome(ctx: *anyopaque, buf: []u8, deadline_ns: ?u64) !usize {
    const socket_ctx: *SocketReadContext = @ptrCast(@alignCast(ctx));
    while (true) {
        if (isStopping(socket_ctx.stop_requested)) return error.Interrupted;
        const n = compat_net.recv(socket_ctx.sockfd, buf, 0) catch |err| {
            if (err == error.Interrupted) {
                if (isStopping(socket_ctx.stop_requested)) return error.Interrupted;
                continue;
            }
            if (err == error.WouldBlock) {
                try compat_net.waitReadable(socket_ctx.sockfd, try compat_net.remainingMs(deadline_ns));
                continue;
            }
            return err;
        };
        return n;
    }
}

pub fn tlsReadSome(ctx: *anyopaque, buf: []u8, deadline_ns: ?u64) !usize {
    const tls_ctx: *TlsReadContext = @ptrCast(@alignCast(ctx));
    const ev_read: u32 = @as(u32, @intCast(platform.compat.poll.POLL.IN));
    const ev_write: u32 = @as(u32, @intCast(platform.compat.poll.POLL.OUT));

    while (true) {
        if (isStopping(tls_ctx.stop_requested)) return error.Interrupted;
        const n = tls_ctx.tls_session.read(buf) catch |err| {
            if (err == error.Interrupted) {
                if (isStopping(tls_ctx.stop_requested)) return error.Interrupted;
                continue;
            }
            if (err == error.WouldBlockRead) {
                try compat_net.waitSocketUntil(tls_ctx.tls_session.socket_fd, ev_read, deadline_ns);
                continue;
            }
            if (err == error.WouldBlockWrite) {
                try compat_net.waitSocketUntil(tls_ctx.tls_session.socket_fd, ev_write, deadline_ns);
                continue;
            }
            return err;
        };
        return n;
    }
}

pub fn read(
    allocator: std.mem.Allocator,
    reader: Reader,
    timeout_ms: u64,
) !ParsedHttpResponse {
    var raw = std.ArrayList(u8).empty;
    defer raw.deinit(allocator);

    const deadline_ns = compat_net.makeDeadlineNs(timeout_ms);
    var body_start: usize = 0;
    var parsed_head: ?ParsedResponseHead = null;
    var chunked_scanner = http1_wire.ChunkedMessageScanner{};
    errdefer if (parsed_head) |*head| head.deinit(allocator);

    while (true) {
        _ = try compat_net.remainingMs(deadline_ns);
        if (parsed_head) |*head| {
            const body_bytes = raw.items[body_start..];
            switch (head.body_mode) {
                .none => return materializeParsedHttpResponse(allocator, &raw, head, body_start, 0, false),
                .content_length => |content_length| {
                    if (content_length > source_limits.MAX_CONTENT_BYTES) return error.ResponseBodyTooLarge;
                    if (body_bytes.len >= content_length) {
                        return materializeParsedHttpResponse(allocator, &raw, head, body_start, content_length, false);
                    }
                },
                .chunked => {
                    if (try chunked_scanner.advance(body_bytes)) |encoded_len| {
                        return materializeParsedHttpResponse(allocator, &raw, head, body_start, encoded_len, true);
                    }
                },
                .close_delimited => {},
            }
        }

        var buf: [8192]u8 = undefined;
        const n = try reader.readSome(buf[0..], deadline_ns);
        if (n == 0) {
            if (parsed_head) |*head| {
                const body_bytes = raw.items[body_start..];
                if (head.body_mode == .close_delimited) {
                    return materializeParsedHttpResponse(allocator, &raw, head, body_start, body_bytes.len, false);
                }
            }
            return error.EndOfStream;
        }
        if (parsed_head != null and raw.items.len - body_start + n > source_limits.MAX_CONTENT_BYTES) {
            return error.ResponseBodyTooLarge;
        }
        try raw.appendSlice(allocator, buf[0..n]);

        while (parsed_head == null) {
            if (try http1_wire.findHeaderBlockEnd(raw.items)) |header_end| {
                parsed_head = try parseResponseHead(allocator, raw.items[0 .. header_end - 4]);
                body_start = header_end;
                const status_code = @backingInt(parsed_head.?.status);
                if (status_code >= 100 and status_code < 200 and status_code != 101) {
                    parsed_head.?.deinit(allocator);
                    parsed_head = null;
                    const remaining_len = raw.items.len - header_end;
                    @memmove(raw.items[0..remaining_len], raw.items[header_end..]);
                    raw.items.len = remaining_len;
                    body_start = 0;
                    continue;
                }
                switch (parsed_head.?.body_mode) {
                    .content_length => |content_length| if (content_length > source_limits.MAX_CONTENT_BYTES) return error.ResponseBodyTooLarge,
                    else => {},
                }
            }
            break;
        }
    }
}

fn materializeParsedHttpResponse(
    allocator: std.mem.Allocator,
    raw: *std.ArrayList(u8),
    parsed_head: *ParsedResponseHead,
    body_start: usize,
    body_len: usize,
    is_chunked: bool,
) !ParsedHttpResponse {
    const body_end = body_start + body_len;
    const decoded = if (is_chunked)
        try http1_wire.decodeChunkedBodyInPlace(raw.items[body_start..body_end])
    else
        raw.items[body_start..body_end];
    @memmove(raw.items[0..decoded.len], decoded);
    raw.items.len = decoded.len;
    const body = try raw.toOwnedSlice(allocator);

    const response = ParsedHttpResponse{
        .status = parsed_head.status,
        .body = body,
        .location = parsed_head.location,
        .etag = parsed_head.etag,
        .last_modified = parsed_head.last_modified,
    };
    parsed_head.location = null;
    parsed_head.etag = null;
    parsed_head.last_modified = null;
    return response;
}

fn parseResponseHead(allocator: std.mem.Allocator, header_blob: []const u8) !ParsedResponseHead {
    const head = try http1_wire.parseResponseHead(header_blob);
    const status: std.http.Status = @fromBackingInt(@intCast(head.status_code));
    const headers = head.headers;

    var result = ParsedResponseHead{
        .status = status,
        .body_mode = try determineResponseBodyMode(status, headers),
        .location = null,
        .etag = null,
        .last_modified = null,
    };
    errdefer result.deinit(allocator);
    result.location = try dupHeaderValue(allocator, headers, "location");
    result.etag = try dupHeaderValue(allocator, headers, "etag");
    result.last_modified = try dupHeaderValue(allocator, headers, "last-modified");
    return result;
}

fn determineResponseBodyMode(status: std.http.Status, headers: []const u8) !ResponseBodyMode {
    const status_code = @backingInt(status);
    if ((status_code >= 100 and status_code < 200) or status_code == 204 or status_code == 304) {
        return .none;
    }
    if (http1_wire.findHeaderValue(headers, "content-encoding")) |encoding| {
        if (!std.ascii.eqlIgnoreCase(encoding, "identity")) {
            return error.UnsupportedContentEncoding;
        }
    }
    const is_chunked = try http1_wire.usesChunkedTransferEncoding(headers);
    const content_length = try http1_wire.parseContentLength(headers);
    if (is_chunked and content_length != null) {
        return error.InvalidResponse;
    }
    if (is_chunked) {
        return .chunked;
    }
    if (content_length) |len| {
        return .{ .content_length = len };
    }
    return .close_delimited;
}

fn dupHeaderValue(allocator: std.mem.Allocator, headers: []const u8, name: []const u8) !?[]u8 {
    const value = http1_wire.findHeaderValue(headers, name) orelse return null;
    return try allocator.dupe(u8, value);
}
