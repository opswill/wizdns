// wire/doh.zig - DNS over HTTPS wire-level request helpers
//
// 职责：
// - 解析 listener 侧 DoH 请求中的 DNS 报文（GET base64 与 POST body 两种模式）
// - URL 路径规范化
//
// 此模块不含 I/O、无状态；供 listener 侧各 HTTP 版本的 DoH 入口复用。
// 它不负责 HTTP 会话、TLS/QUIC 协商、也不负责上游 DoH 出站请求构造。

const std = @import("std");
const framing = @import("dns/framing.zig");

/// POST body 所有权模式：
/// - borrow：直接借用调用方传入的切片（调用方保证生命周期）
/// - copy：复制一份到 allocator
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

/// 解析 URL query 参数（不做 URL decode，调用方按协议自行处理）。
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

/// 从 listener 侧 DoH 请求片段中提取 DNS 报文。
///
/// - GET  /dns-query?dns=<base64url>  → base64 解码后返回
/// - POST /dns-query                  → 直接返回 body（按 post_mode 决定是否复制）
///
/// 当前供各 DoH 请求入口复用；返回切片由 allocator 或
/// （borrow 模式下）调用方持有。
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
    const normalized_path = blk: {
        if (std.mem.startsWith(u8, path, "/")) break :blk path;

        if (std.mem.startsWith(u8, path, "http://") or std.mem.startsWith(u8, path, "https://")) {
            const scheme_sep = std.mem.find(u8, path, "://") orelse break :blk path;
            const after_authority = path[scheme_sep + 3 ..];
            if (std.mem.findScalar(u8, after_authority, '/')) |slash| {
                break :blk after_authority[slash..];
            }
        }

        break :blk path;
    };

    const path_end = std.mem.findScalar(u8, normalized_path, '?') orelse normalized_path.len;
    if (!std.mem.eql(u8, normalized_path[0..path_end], "/dns-query")) return error.InvalidPath;

    if (std.mem.eql(u8, method, "GET")) {
        const qmark = std.mem.findScalar(u8, normalized_path, '?') orelse return error.MissingQuery;
        const query = normalized_path[qmark + 1 ..];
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
