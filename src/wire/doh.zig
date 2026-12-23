// wire/doh.zig - DNS over HTTPS wire-level request helpers

const std = @import("std");
const framing = @import("dns/framing.zig");

pub const PostBodyMode = enum {
    borrow,
    copy,
};

pub const ParsedDnsQuery = struct {
    bytes: []const u8,
    used_scratch: bool = false,
};

pub fn isDnsMessageContentType(content_type: []const u8) bool {
    const trimmed = std.mem.trim(u8, content_type, " \t");
    if (trimmed.len == 0) return false;

    const semi = std.mem.findScalar(u8, trimmed, ';') orelse trimmed.len;
    const media_type = std.mem.trim(u8, trimmed[0..semi], " \t");
    return std.ascii.eqlIgnoreCase(media_type, "application/dns-message");
}

/// Query values are not URL-decoded.
pub fn findQueryParam(query: []const u8, key: []const u8) ?[]const u8 {
    var it = std.mem.splitScalar(u8, query, '&');
    while (it.next()) |pair| {
        const eq = std.mem.findScalar(u8, pair, '=') orelse continue;
        const k = pair[0..eq];
        if (!std.mem.eql(u8, k, key)) continue;
        return pair[eq + 1 ..];
    }
    return null;
}

/// GET allocates decoded bytes. POST ownership follows the selected body mode.
pub fn parseDnsQueryFromParts(
    allocator: std.mem.Allocator,
    method: []const u8,
    path: []const u8,
    body: []const u8,
    post_mode: PostBodyMode,
) ![]const u8 {
    return (try parseDnsQueryFromPartsWithScratch(
        allocator,
        method,
        path,
        body,
        post_mode,
        null,
    )).bytes;
}

pub fn parseDnsQueryFromPartsWithScratch(
    allocator: std.mem.Allocator,
    method: []const u8,
    path: []const u8,
    body: []const u8,
    post_mode: PostBodyMode,
    get_scratch: ?[]u8,
) !ParsedDnsQuery {
    const path_end = std.mem.findScalar(u8, path, '?') orelse path.len;
    const target = path[0..path_end];
    if (!std.mem.eql(u8, target, "/dns-query")) {
        const absolute = std.mem.cutPrefix(u8, target, "https://") orelse
            std.mem.cutPrefix(u8, target, "http://") orelse return error.InvalidPath;
        const slash = std.mem.findAny(u8, absolute, "/#") orelse return error.InvalidPath;
        if (slash == 0 or !std.mem.eql(u8, absolute[slash..], "/dns-query")) return error.InvalidPath;
    }

    if (std.mem.eql(u8, method, "GET")) {
        if (path_end == path.len) return error.MissingQuery;
        const query = path[path_end + 1 ..];
        const dns_param = findQueryParam(query, "dns") orelse return error.MissingDnsParam;
        if (dns_param.len == 0) return error.EmptyBody;
        const decoder = std.base64.url_safe_no_pad.Decoder;
        const out_len = try decoder.calcSizeForSlice(dns_param);
        if (out_len == 0) return error.EmptyBody;
        if (out_len > framing.MAX_PAYLOAD_BYTES) return error.PayloadTooLarge;
        if (get_scratch) |scratch| {
            if (out_len <= scratch.len) {
                const out = scratch[0..out_len];
                _ = try decoder.decode(out, dns_param);
                return .{ .bytes = out, .used_scratch = true };
            }
        }
        const out = try allocator.alloc(u8, out_len);
        errdefer allocator.free(out);
        _ = try decoder.decode(out, dns_param);
        return .{ .bytes = out };
    }

    if (std.mem.eql(u8, method, "POST")) {
        if (body.len == 0) return error.EmptyBody;
        if (body.len > framing.MAX_PAYLOAD_BYTES) return error.PayloadTooLarge;
        return .{
            .bytes = switch (post_mode) {
                .borrow => body,
                .copy => try allocator.dupe(u8, body),
            },
        };
    }

    return error.MethodNotAllowed;
}
