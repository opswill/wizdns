// HTTP/1 DoH request parsing helpers.

const std = @import("std");
const request_limits = @import("../request_limits.zig");
const http1_wire = @import("../../../wire/http1.zig");

pub const Request = struct {
    method: []const u8,
    path: []const u8,
    version: []const u8,
    body: []const u8,
    content_type: ?[]const u8,
    host_present: bool,
    keep_alive: bool,
    consumed_len: usize,
};

pub const ParsedRequestHeaders = struct {
    content_length: ?usize = null,
    content_type: ?[]const u8 = null,
    connection_close: bool = false,
    connection_keep_alive: bool = false,
    host_present: bool = false,
};

pub fn headerValueHasToken(value: []const u8, token: []const u8) bool {
    var tok_it = std.mem.splitScalar(u8, value, ',');
    while (tok_it.next()) |tok_raw| {
        const tok = std.mem.trim(u8, tok_raw, " \t");
        if (std.ascii.eqlIgnoreCase(tok, token)) return true;
    }
    return false;
}

pub fn parseRequestHeaders(headers: []const u8) !ParsedRequestHeaders {
    var parsed: ParsedRequestHeaders = .{};
    var it = std.mem.splitSequence(u8, headers, "\r\n");
    var header_count: usize = 0;
    while (it.next()) |line| {
        if (line.len == 0) continue;
        if (header_count >= request_limits.MAX_HEADER_FIELDS) return error.TooManyHeaders;
        header_count += 1;

        const header = try http1_wire.parseHeaderLine(line);
        const key = header.name;
        const value = header.value;

        if (std.ascii.eqlIgnoreCase(key, "content-length")) {
            var value_it = std.mem.splitScalar(u8, value, ',');
            while (value_it.next()) |raw| {
                const item = std.mem.trim(u8, raw, " \t");
                if (item.len == 0) return error.InvalidContentLength;
                for (item) |byte| if (!std.ascii.isDigit(byte)) return error.InvalidContentLength;
                const parsed_len = std.fmt.parseInt(usize, item, 10) catch return error.InvalidContentLength;
                if (parsed.content_length) |expected| {
                    if (expected != parsed_len) return error.InvalidContentLength;
                } else {
                    parsed.content_length = parsed_len;
                }
            }
            continue;
        }
        if (std.ascii.eqlIgnoreCase(key, "content-type")) {
            if (parsed.content_type != null) return error.DuplicateHeader;
            parsed.content_type = value;
            continue;
        }
        if (std.ascii.eqlIgnoreCase(key, "host")) {
            if (parsed.host_present) return error.DuplicateHeader;
            parsed.host_present = true;
            continue;
        }
        if (std.ascii.eqlIgnoreCase(key, "transfer-encoding")) {
            return error.UnsupportedTransferEncoding;
        }
        if (std.ascii.eqlIgnoreCase(key, "expect")) {
            return error.UnsupportedExpectation;
        }
        if (std.ascii.eqlIgnoreCase(key, "connection")) {
            if (headerValueHasToken(value, "close")) parsed.connection_close = true;
            if (headerValueHasToken(value, "keep-alive")) parsed.connection_keep_alive = true;
        }
    }
    return parsed;
}

pub fn validateDohRequest(req: Request) !void {
    if (!std.mem.eql(u8, req.version, "HTTP/1.1") and !std.mem.eql(u8, req.version, "HTTP/1.0")) {
        return error.UnsupportedHttpVersion;
    }
    if (std.mem.eql(u8, req.version, "HTTP/1.1") and !req.host_present) return error.MissingHost;
}

pub fn shouldKeepAliveParsed(version: []const u8, parsed_headers: ParsedRequestHeaders) bool {
    if (std.mem.eql(u8, version, "HTTP/1.1")) return !parsed_headers.connection_close;
    if (std.mem.eql(u8, version, "HTTP/1.0")) return parsed_headers.connection_keep_alive and !parsed_headers.connection_close;
    return false;
}

pub fn split3(line: []const u8, sep: u8) ?[3][]const u8 {
    const first = std.mem.findScalar(u8, line, sep) orelse return null;
    const second = std.mem.findScalarPos(u8, line, first + 1, sep) orelse return null;
    return .{ line[0..first], line[first + 1 .. second], line[second + 1 ..] };
}
