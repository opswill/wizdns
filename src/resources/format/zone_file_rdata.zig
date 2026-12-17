// RDATA parser helpers for zone_file resources.

const std = @import("std");
const types = @import("../types.zig");
const logger = @import("../../observability/logger.zig");
const platform = @import("../../platform/mod.zig");
const dns_name = @import("../../wire/dns/mod.zig").name;

const dns_resolve = platform.compat.dns_resolve;
const socket = platform.compat.socket;
const SCOPE = "resource.format.zone_file";

fn ipv4Bytes(addr: dns_resolve.Address) ![4]u8 {
    if (addr.family() != socket.AF.INET) return error.InvalidAddressFamily;
    const ip = try addr.getIpBytes();
    return switch (ip) {
        .ip4 => |bytes| bytes,
        else => error.InvalidAddressFamily,
    };
}

fn ipv6Bytes(addr: dns_resolve.Address) ![16]u8 {
    if (addr.family() != socket.AF.INET6) return error.InvalidAddressFamily;
    const ip = try addr.getIpBytes();
    return switch (ip) {
        .ip6 => |bytes| bytes,
        else => error.InvalidAddressFamily,
    };
}

pub fn parse(
    allocator: std.mem.Allocator,
    origin: []const u8,
    rtype: types.ZoneRecordType,
    parts: anytype,
    line_num: usize,
) !types.ZoneRecordData {
    return switch (rtype) {
        .A => blk: {
            const ip_str = parts.next() orelse {
                logger.err(SCOPE, "第 {d} 行：A 记录缺少 IP 地址", .{line_num});
                return error.InvalidRdata;
            };
            const addr = dns_resolve.parseIpLiteral(ip_str, 0) catch |err| {
                logger.err(SCOPE, "第 {d} 行：无效的 IPv4 地址 '{s}'：{}", .{ line_num, ip_str, err });
                return error.InvalidRdata;
            };
            if (addr.family() != socket.AF.INET) {
                logger.err(SCOPE, "第 {d} 行：A 记录要求 IPv4，但得到非 IPv4 地址 '{s}'", .{ line_num, ip_str });
                return error.InvalidRdata;
            }
            break :blk types.ZoneRecordData{ .A = try ipv4Bytes(addr) };
        },
        .AAAA => blk: {
            const ip_str = parts.next() orelse {
                logger.err(SCOPE, "第 {d} 行：AAAA 记录缺少 IP 地址", .{line_num});
                return error.InvalidRdata;
            };
            const addr = dns_resolve.parseIpLiteral(ip_str, 0) catch |err| {
                logger.err(SCOPE, "第 {d} 行：无效的 IPv6 地址 '{s}'：{}", .{ line_num, ip_str, err });
                return error.InvalidRdata;
            };
            if (addr.family() != socket.AF.INET6) {
                logger.err(SCOPE, "第 {d} 行：AAAA 记录要求 IPv6，但得到非 IPv6 地址 '{s}'", .{ line_num, ip_str });
                return error.InvalidRdata;
            }
            break :blk types.ZoneRecordData{ .AAAA = try ipv6Bytes(addr) };
        },
        .CNAME => blk: {
            const target = parts.next() orelse {
                logger.err(SCOPE, "第 {d} 行：CNAME 记录缺少目标域名", .{line_num});
                return error.InvalidRdata;
            };
            const normalized = try normalizeName(allocator, origin, target);
            break :blk types.ZoneRecordData{ .CNAME = normalized };
        },
        .NS => blk: {
            const nsdname = parts.next() orelse {
                logger.err(SCOPE, "第 {d} 行：NS 记录缺少域名服务器", .{line_num});
                return error.InvalidRdata;
            };
            const normalized = try normalizeName(allocator, origin, nsdname);
            break :blk types.ZoneRecordData{ .NS = normalized };
        },
        .MX => blk: {
            const priority_str = parts.next() orelse {
                logger.err(SCOPE, "第 {d} 行：MX 记录缺少优先级", .{line_num});
                return error.InvalidRdata;
            };
            const priority = std.fmt.parseInt(u16, priority_str, 10) catch |err| {
                logger.err(SCOPE, "第 {d} 行：MX 优先级无效 '{s}'：{}", .{ line_num, priority_str, err });
                return error.InvalidRdata;
            };
            const exchange = parts.next() orelse {
                logger.err(SCOPE, "第 {d} 行：MX 记录缺少邮件交换服务器", .{line_num});
                return error.InvalidRdata;
            };
            const normalized = try normalizeName(allocator, origin, exchange);
            break :blk types.ZoneRecordData{
                .MX = .{
                    .priority = priority,
                    .exchange = normalized,
                },
            };
        },
        .TXT => blk: {
            var txt_parts = std.ArrayList(u8).empty;
            errdefer txt_parts.deinit(allocator);

            const text = parts.rest();
            var i: usize = 0;
            var has_value = false;
            var prev_was_unquoted = false;
            while (i < text.len) {
                while (i < text.len and std.ascii.isWhitespace(text[i])) : (i += 1) {}
                if (i >= text.len) break;

                if (text[i] == '"') {
                    i += 1;
                    has_value = true;
                    prev_was_unquoted = false;
                    var closed = false;
                    while (i < text.len) : (i += 1) {
                        const ch = text[i];
                        if (ch == '"') {
                            closed = true;
                            i += 1;
                            break;
                        }
                        if (ch == '\\') {
                            const escaped_byte = try decodeEscape(text, &i);
                            try txt_parts.append(allocator, escaped_byte);
                        } else {
                            try txt_parts.append(allocator, ch);
                        }
                    }
                    if (!closed) return error.InvalidRdata;
                } else {
                    if (prev_was_unquoted) try txt_parts.append(allocator, ' ');
                    has_value = true;
                    prev_was_unquoted = true;
                    while (i < text.len and !std.ascii.isWhitespace(text[i])) : (i += 1) {
                        const ch = text[i];
                        if (ch == '"') return error.InvalidRdata;
                        if (ch == '\\') {
                            const escaped_byte = try decodeEscape(text, &i);
                            try txt_parts.append(allocator, escaped_byte);
                        } else {
                            try txt_parts.append(allocator, ch);
                        }
                    }
                }
            }
            if (!has_value) return error.InvalidRdata;
            parts.index = parts.buffer.len;

            break :blk types.ZoneRecordData{ .TXT = try txt_parts.toOwnedSlice(allocator) };
        },
        .SOA => blk: {
            const mname_raw = nextNonParen(parts) orelse return error.InvalidRdata;
            const mname = try normalizeName(allocator, origin, mname_raw);
            errdefer allocator.free(mname);

            const rname_raw = nextNonParen(parts) orelse return error.InvalidRdata;
            const rname = try normalizeName(allocator, origin, rname_raw);
            errdefer allocator.free(rname);

            const serial_str = nextNonParen(parts) orelse return error.InvalidRdata;
            const serial = std.fmt.parseInt(u32, serial_str, 10) catch return error.InvalidRdata;

            const refresh_str = nextNonParen(parts) orelse return error.InvalidRdata;
            const refresh = std.fmt.parseInt(u32, refresh_str, 10) catch return error.InvalidRdata;

            const retry_str = nextNonParen(parts) orelse return error.InvalidRdata;
            const retry = std.fmt.parseInt(u32, retry_str, 10) catch return error.InvalidRdata;

            const expire_str = nextNonParen(parts) orelse return error.InvalidRdata;
            const expire = std.fmt.parseInt(u32, expire_str, 10) catch return error.InvalidRdata;

            const minimum_str = nextNonParen(parts) orelse return error.InvalidRdata;
            const minimum = std.fmt.parseInt(u32, minimum_str, 10) catch return error.InvalidRdata;

            break :blk types.ZoneRecordData{
                .SOA = .{
                    .mname = mname,
                    .rname = rname,
                    .serial = serial,
                    .refresh = refresh,
                    .retry = retry,
                    .expire = expire,
                    .minimum = minimum,
                },
            };
        },
        .PTR => blk: {
            const target = parts.next() orelse {
                logger.err(SCOPE, "第 {d} 行：PTR 记录缺少目标域名", .{line_num});
                return error.InvalidRdata;
            };
            const normalized = try normalizeName(allocator, origin, target);
            break :blk types.ZoneRecordData{ .PTR = normalized };
        },
        .HINFO => blk: {
            const cpu_owned = try nextCharString(parts, allocator);
            errdefer allocator.free(cpu_owned);
            const os_owned = try nextCharString(parts, allocator);
            errdefer allocator.free(os_owned);

            break :blk types.ZoneRecordData{
                .HINFO = .{
                    .cpu = cpu_owned,
                    .os = os_owned,
                },
            };
        },
        .RP => blk: {
            const mbox = parts.next() orelse return error.InvalidRdata;
            const txt = parts.next() orelse return error.InvalidRdata;
            const mbox_owned = try normalizeName(allocator, origin, mbox);
            errdefer allocator.free(mbox_owned);
            const txt_owned = try normalizeName(allocator, origin, txt);
            errdefer allocator.free(txt_owned);

            break :blk types.ZoneRecordData{
                .RP = .{
                    .mbox = mbox_owned,
                    .txt = txt_owned,
                },
            };
        },
        .SRV => blk: {
            const priority_str = parts.next() orelse {
                logger.err(SCOPE, "第 {d} 行：SRV 记录缺少 priority", .{line_num});
                return error.InvalidRdata;
            };
            const priority = std.fmt.parseInt(u16, priority_str, 10) catch |err| {
                logger.err(SCOPE, "第 {d} 行：SRV priority 无效 '{s}'：{}", .{ line_num, priority_str, err });
                return error.InvalidRdata;
            };

            const weight_str = parts.next() orelse {
                logger.err(SCOPE, "第 {d} 行：SRV 记录缺少 weight", .{line_num});
                return error.InvalidRdata;
            };
            const weight = std.fmt.parseInt(u16, weight_str, 10) catch |err| {
                logger.err(SCOPE, "第 {d} 行：SRV weight 无效 '{s}'：{}", .{ line_num, weight_str, err });
                return error.InvalidRdata;
            };

            const port_str = parts.next() orelse {
                logger.err(SCOPE, "第 {d} 行：SRV 记录缺少 port", .{line_num});
                return error.InvalidRdata;
            };
            const port = std.fmt.parseInt(u16, port_str, 10) catch |err| {
                logger.err(SCOPE, "第 {d} 行：SRV port 无效 '{s}'：{}", .{ line_num, port_str, err });
                return error.InvalidRdata;
            };

            const target = parts.next() orelse {
                logger.err(SCOPE, "第 {d} 行：SRV 记录缺少 target", .{line_num});
                return error.InvalidRdata;
            };
            const normalized = try normalizeName(allocator, origin, target);

            break :blk types.ZoneRecordData{
                .SRV = .{
                    .priority = priority,
                    .weight = weight,
                    .port = port,
                    .target = normalized,
                },
            };
        },
        .NAPTR => blk: {
            const order = std.fmt.parseInt(u16, parts.next() orelse return error.InvalidRdata, 10) catch return error.InvalidRdata;
            const preference = std.fmt.parseInt(u16, parts.next() orelse return error.InvalidRdata, 10) catch return error.InvalidRdata;
            const flags = try nextCharString(parts, allocator);
            errdefer allocator.free(flags);
            const service = try nextCharString(parts, allocator);
            errdefer allocator.free(service);
            const regexp = try nextCharString(parts, allocator);
            errdefer allocator.free(regexp);
            const replacement = try normalizeName(allocator, origin, parts.next() orelse return error.InvalidRdata);
            errdefer allocator.free(replacement);

            break :blk types.ZoneRecordData{
                .NAPTR = .{
                    .order = order,
                    .preference = preference,
                    .flags = flags,
                    .service = service,
                    .regexp = regexp,
                    .replacement = replacement,
                },
            };
        },
        .DNAME => blk: {
            const target = parts.next() orelse return error.InvalidRdata;
            const normalized = try normalizeName(allocator, origin, target);
            break :blk types.ZoneRecordData{ .DNAME = normalized };
        },
        .DS, .CDS => blk: {
            const key_tag = std.fmt.parseInt(u16, parts.next() orelse return error.InvalidRdata, 10) catch return error.InvalidRdata;
            const algorithm = std.fmt.parseInt(u8, parts.next() orelse return error.InvalidRdata, 10) catch return error.InvalidRdata;
            const digest_type = std.fmt.parseInt(u8, parts.next() orelse return error.InvalidRdata, 10) catch return error.InvalidRdata;
            const digest = try allocator.dupe(u8, parts.next() orelse return error.InvalidRdata);

            if (rtype == .DS) {
                break :blk types.ZoneRecordData{ .DS = .{ .key_tag = key_tag, .algorithm = algorithm, .digest_type = digest_type, .digest = digest } };
            } else {
                break :blk types.ZoneRecordData{ .CDS = .{ .key_tag = key_tag, .algorithm = algorithm, .digest_type = digest_type, .digest = digest } };
            }
        },
        .SSHFP => blk: {
            const algorithm = std.fmt.parseInt(u8, parts.next() orelse return error.InvalidRdata, 10) catch return error.InvalidRdata;
            const fp_type = std.fmt.parseInt(u8, parts.next() orelse return error.InvalidRdata, 10) catch return error.InvalidRdata;
            const fingerprint = try allocator.dupe(u8, parts.next() orelse return error.InvalidRdata);

            break :blk types.ZoneRecordData{ .SSHFP = .{ .algorithm = algorithm, .fp_type = fp_type, .fingerprint = fingerprint } };
        },
        .DNSKEY, .CDNSKEY => blk: {
            const flags = std.fmt.parseInt(u16, parts.next() orelse return error.InvalidRdata, 10) catch return error.InvalidRdata;
            const protocol = std.fmt.parseInt(u8, parts.next() orelse return error.InvalidRdata, 10) catch return error.InvalidRdata;
            const algorithm = std.fmt.parseInt(u8, parts.next() orelse return error.InvalidRdata, 10) catch return error.InvalidRdata;
            const public_key = try allocator.dupe(u8, parts.next() orelse return error.InvalidRdata);

            if (rtype == .DNSKEY) {
                break :blk types.ZoneRecordData{ .DNSKEY = .{ .flags = flags, .protocol = protocol, .algorithm = algorithm, .public_key = public_key } };
            } else {
                break :blk types.ZoneRecordData{ .CDNSKEY = .{ .flags = flags, .protocol = protocol, .algorithm = algorithm, .public_key = public_key } };
            }
        },
        .TLSA, .SMIMEA => blk: {
            const usage = std.fmt.parseInt(u8, parts.next() orelse return error.InvalidRdata, 10) catch return error.InvalidRdata;
            const selector = std.fmt.parseInt(u8, parts.next() orelse return error.InvalidRdata, 10) catch return error.InvalidRdata;
            const matching_type = std.fmt.parseInt(u8, parts.next() orelse return error.InvalidRdata, 10) catch return error.InvalidRdata;
            const cert_data = try allocator.dupe(u8, parts.next() orelse return error.InvalidRdata);

            if (rtype == .TLSA) {
                break :blk types.ZoneRecordData{ .TLSA = .{ .usage = usage, .selector = selector, .matching_type = matching_type, .cert_data = cert_data } };
            } else {
                break :blk types.ZoneRecordData{ .SMIMEA = .{ .usage = usage, .selector = selector, .matching_type = matching_type, .cert_data = cert_data } };
            }
        },
        .CAA => blk: {
            const flags = std.fmt.parseInt(u8, parts.next() orelse return error.InvalidRdata, 10) catch return error.InvalidRdata;
            const tag = try allocator.dupe(u8, parts.next() orelse return error.InvalidRdata);
            errdefer allocator.free(tag);
            const value = try nextCharString(parts, allocator);
            errdefer allocator.free(value);

            break :blk types.ZoneRecordData{ .CAA = .{ .flags = flags, .tag = tag, .value = value } };
        },
        .LOC, .APL, .CERT, .IPSECKEY, .RRSIG, .NSEC, .OPENPGPKEY, .CSYNC, .HTTPS, .SVCB => blk: {
            var raw_parts = std.ArrayList(u8).empty;
            errdefer raw_parts.deinit(allocator);

            var first = true;
            while (parts.next()) |part| {
                if (!first) try raw_parts.append(allocator, ' ');
                first = false;
                try raw_parts.appendSlice(allocator, part);
            }
            if (raw_parts.items.len == 0) return error.InvalidRdata;

            const raw_data = try raw_parts.toOwnedSlice(allocator);

            break :blk switch (rtype) {
                .LOC => types.ZoneRecordData{ .LOC = raw_data },
                .APL => types.ZoneRecordData{ .APL = raw_data },
                .CERT => types.ZoneRecordData{ .CERT = raw_data },
                .IPSECKEY => types.ZoneRecordData{ .IPSECKEY = raw_data },
                .RRSIG => types.ZoneRecordData{ .RRSIG = raw_data },
                .NSEC => types.ZoneRecordData{ .NSEC = raw_data },
                .OPENPGPKEY => types.ZoneRecordData{ .OPENPGPKEY = raw_data },
                .CSYNC => types.ZoneRecordData{ .CSYNC = raw_data },
                .HTTPS => types.ZoneRecordData{ .HTTPS = raw_data },
                .SVCB => types.ZoneRecordData{ .SVCB = raw_data },
                else => unreachable,
            };
        },
    };
}

fn normalizeName(allocator: std.mem.Allocator, origin: []const u8, name: []const u8) ![]u8 {
    return dns_name.normalizeWithOriginAlloc(allocator, name, origin);
}

fn decodeEscape(text: []const u8, idx: *usize) !u8 {
    idx.* += 1;
    if (idx.* >= text.len) return error.InvalidRdata;
    const value = text[idx.*];
    if (std.ascii.isDigit(value)) {
        if (text.len - idx.* < 3) return error.InvalidRdata;
        const digits = text[idx.*..][0..3];
        for (digits) |digit| if (!std.ascii.isDigit(digit)) return error.InvalidRdata;
        const parsed = std.fmt.parseInt(u8, digits, 10) catch return error.InvalidRdata;
        idx.* += 2;
        return parsed;
    }
    return value;
}

/// Reads a single RFC 1035 `<character-string>` (quoted with spaces/escapes, or unquoted token).
fn nextCharString(parts: anytype, allocator: std.mem.Allocator) ![]u8 {
    const buf = parts.buffer;
    var i = parts.index;
    while (i < buf.len and std.ascii.isWhitespace(buf[i])) : (i += 1) {}
    if (i >= buf.len) return error.InvalidRdata;

    var out = std.ArrayList(u8).empty;
    errdefer out.deinit(allocator);

    if (buf[i] == '"') {
        i += 1;
        var closed = false;
        while (i < buf.len) : (i += 1) {
            const ch = buf[i];
            if (ch == '"') {
                closed = true;
                i += 1;
                break;
            }
            if (ch == '\\') {
                try out.append(allocator, try decodeEscape(buf, &i));
            } else {
                try out.append(allocator, ch);
            }
        }
        if (!closed) return error.InvalidRdata;
        if (i < buf.len and !std.ascii.isWhitespace(buf[i])) return error.InvalidRdata;
    } else {
        while (i < buf.len and !std.ascii.isWhitespace(buf[i])) : (i += 1) {
            const ch = buf[i];
            if (ch == '"') return error.InvalidRdata;
            if (ch == '\\') {
                try out.append(allocator, try decodeEscape(buf, &i));
            } else {
                try out.append(allocator, ch);
            }
        }
    }

    parts.index = i;
    return out.toOwnedSlice(allocator);
}

fn nextNonParen(parts: anytype) ?[]const u8 {
    return parts.next();
}
