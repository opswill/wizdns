// Listener and global configuration validation helpers.

const std = @import("std");
const types = @import("types.zig");
const dns_resolve = @import("../platform/mod.zig").compat.dns_resolve;
const wire = @import("../wire/mod.zig");
const alpn = wire.alpn;
const dns_transport = wire.dns_transport;
const runtime_limits = @import("../runtime/limits.zig");
const common = @import("diagnostics.zig");

const SCOPE = "config.validator";

pub const TransportUsage = struct {
    uses_tcp: bool = false,
    uses_udp: bool = false,
};

fn reportError(path: []const u8, comptime fmt: []const u8, args: anytype) void {
    common.reportLoadError(SCOPE, path, fmt, args);
}

fn validateCacheCapacity(path: []const u8, max_entries: ?usize, max_size: ?u64) !void {
    if (max_entries == null and max_size == null) {
        reportError(path, "启用 cache 时必须配置 max_entries 或 max_size 至少一个容量限制", .{});
        return error.InvalidCacheSize;
    }
    if (max_entries) |entries| {
        if (entries == 0) {
            var pbuf: [common.MAX_PATH_BUF]u8 = undefined;
            const p = common.formatPath(&pbuf, path, "max_entries", .{});
            reportError(p, "max_entries 必须大于 0", .{});
            return error.InvalidCacheSize;
        }
    }
    if (max_size) |size| {
        if (size == 0) {
            var pbuf: [common.MAX_PATH_BUF]u8 = undefined;
            const p = common.formatPath(&pbuf, path, "max_size", .{});
            reportError(p, "max_size 必须大于 0（单位 MB）", .{});
            return error.InvalidCacheSize;
        }
        _ = types.cacheSizeToBytes(size) catch {
            var pbuf: [common.MAX_PATH_BUF]u8 = undefined;
            const p = common.formatPath(&pbuf, path, "max_size", .{});
            reportError(p, "max_size 过大", .{});
            return error.InvalidCacheSize;
        };
    }
}

pub fn classifyTransportUsage(protocol: []const u8, tls: ?types.ListenerTLSConfig) TransportUsage {
    return switch (dns_transport.Protocol.fromConfigString(protocol) orelse return .{}) {
        .udp, .doq => .{ .uses_udp = true },
        .tcp, .dot => .{ .uses_tcp = true },
        .doh => blk: {
            const alpn_protocols = if (tls) |cfg| cfg.alpn_protocols else null;
            break :blk .{
                .uses_tcp = alpn.listenerDohSupportsStream(alpn_protocols),
                .uses_udp = alpn.listenerDohSupportsH3(alpn_protocols),
            };
        },
        .doh1, .doh2, .doh3 => unreachable,
    };
}

fn canonicalIpBytes(addr: *const dns_resolve.Address) ?dns_resolve.IpBytes {
    const raw = addr.getIpBytes() catch return null;
    return switch (raw) {
        .ip4 => raw,
        .ip6 => |bytes| blk: {
            // Unwrap IPv4-mapped IPv6 (::ffff:a.b.c.d) so conflicts with IPv4 binds are caught.
            const v4_mapped_prefix = [12]u8{ 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff };
            if (std.mem.eql(u8, bytes[0..12], &v4_mapped_prefix)) {
                break :blk .{ .ip4 = bytes[12..16].* };
            }
            break :blk raw;
        },
    };
}

fn addressesOverlap(lhs: *const dns_resolve.Address, rhs: *const dns_resolve.Address) bool {
    if (lhs.getPort() == 0 or rhs.getPort() == 0 or lhs.getPort() != rhs.getPort()) return false;
    const lhs_ip = canonicalIpBytes(lhs) orelse return false;
    const rhs_ip = canonicalIpBytes(rhs) orelse return false;
    return switch (lhs_ip) {
        .ip4 => |lhs_bytes| switch (rhs_ip) {
            .ip4 => |rhs_bytes| lhs.isUnspecified() or rhs.isUnspecified() or std.mem.eql(u8, &lhs_bytes, &rhs_bytes),
            .ip6 => rhs.isUnspecified(),
        },
        .ip6 => |lhs_bytes| switch (rhs_ip) {
            .ip4 => lhs.isUnspecified(),
            .ip6 => |rhs_bytes| lhs.isUnspecified() or rhs.isUnspecified() or std.mem.eql(u8, &lhs_bytes, &rhs_bytes),
        },
    };
}

fn validateDohAlpn(lpath: []const u8, tls: types.ListenerTLSConfig) !TransportUsage {
    if (tls.alpn_protocols) |protocols| {
        if (protocols.len == 0) {
            var pbuf: [common.MAX_PATH_BUF]u8 = undefined;
            reportError(common.formatPath(&pbuf, lpath, "tls.alpn_protocols", .{}), "listener protocol=doh 时，tls.alpn_protocols 不能为空数组", .{});
            return error.UnsupportedProtocol;
        }
        for (protocols) |name| {
            if (alpn.classifyDohVersion(name) == null) {
                var pbuf: [common.MAX_PATH_BUF]u8 = undefined;
                reportError(common.formatPath(&pbuf, lpath, "tls.alpn_protocols", .{}), "listener protocol=doh 不支持的 ALPN 协议: {s}", .{name});
                return error.UnsupportedProtocol;
            }
        }
    }
    const usage = classifyTransportUsage(dns_transport.Protocol.doh.toString(), tls);
    if (!usage.uses_tcp and !usage.uses_udp) {
        var pbuf: [common.MAX_PATH_BUF]u8 = undefined;
        const p = common.formatPath(&pbuf, lpath, "tls.alpn_protocols", .{});
        reportError(p, "listener protocol=doh 时，tls.alpn_protocols 必须包含 http/1.1 / h2 / h3 之一；省略该字段时默认启用 h2 + http/1.1", .{});
        return error.UnsupportedProtocol;
    }
    return usage;
}

fn validateNonDohAlpn(lpath: []const u8, protocol: dns_transport.Protocol, alpn_protocols: ?[]const []const u8) !void {
    const protocols = alpn_protocols orelse return;
    var pbuf: [common.MAX_PATH_BUF]u8 = undefined;
    const p = common.formatPath(&pbuf, lpath, "tls.alpn_protocols", .{});
    if (protocols.len == 0) {
        reportError(p, "tls.alpn_protocols 不能为空数组", .{});
        return error.UnsupportedProtocol;
    }
    for (protocols) |token| {
        if (token.len == 0 or token.len > 255) {
            reportError(p, "tls.alpn_protocols 每项长度必须在 1 到 255 字节之间", .{});
            return error.UnsupportedProtocol;
        }
        if (protocol == .doq and !alpn.isDoq(token)) {
            reportError(p, "DoQ 监听器 tls.alpn_protocols 仅支持 doq: {s}", .{token});
            return error.UnsupportedProtocol;
        }
    }
}

pub fn validateGlobalConfig(cfg: *const types.Config) !void {
    const g = cfg.global orelse return;

    if (g.cache) |cache| {
        if (cache.refresh_concurrency) |refresh_concurrency| {
            if (refresh_concurrency == 0 or refresh_concurrency > runtime_limits.MAX_REFRESH_CONCURRENCY) {
                reportError("global.cache.refresh_concurrency", "refresh_concurrency 必须在 1 到 {d} 之间", .{runtime_limits.MAX_REFRESH_CONCURRENCY});
                return error.InvalidRuntimeLimit;
            }
        }
        if (cache.packet) |packet| {
            try validateDnsPacketCache("global.cache.packet", packet);
        }
        if (cache.response) |response| {
            try validateDnsPacketCache("global.cache.response", response);
        }
    }

    if (g.log) |l| {
        if (!types.isValidLogLevel(l.level)) {
            reportError("global.log.level", "不支持的日志级别: {s}", .{l.level});
            return error.InvalidLogLevel;
        }
        if (l.output) |output| {
            if (output.len == 0) {
                reportError("global.log.output", "output 不能为空字符串", .{});
                return error.InvalidLogOutput;
            }
        }
        if (l.rotate) |r| {
            if (!r.daily and r.max_size == null) {
                reportError("global.log.rotate", "rotate 已配置，但未设置 daily 或 max_size", .{});
                return error.InvalidLogRotateConfig;
            }
            if (r.max_size) |max_size| {
                if (max_size == 0) {
                    reportError("global.log.rotate.max_size", "max_size 必须大于 0（单位 MB）", .{});
                    return error.InvalidLogRotateMaxSize;
                }
                _ = std.math.mul(u64, max_size, 1024 * 1024) catch {
                    reportError("global.log.rotate.max_size", "max_size 过大导致字节数溢出", .{});
                    return error.InvalidLogRotateMaxSize;
                };
            }
            if (r.max_files == 0) {
                reportError("global.log.rotate.max_files", "max_files 必须大于等于 1", .{});
                return error.InvalidLogRotateMaxFiles;
            }
        }
    }

    if (g.metrics) |metrics| {
        if (metrics.port == 0) {
            reportError("global.metrics.port", "port 必须大于 0", .{});
            return error.InvalidMetricsPort;
        }

        const metrics_addr = dns_resolve.parseIpLiteral(metrics.address, metrics.port) catch {
            reportError("global.metrics.address", "metrics 监听地址格式非法（仅支持 IP/IPv6）: {s}", .{metrics.address});
            return error.InvalidMetricsAddress;
        };

        for (cfg.listeners) |lst| {
            const usage = classifyTransportUsage(lst.protocol, lst.tls);
            if (!usage.uses_tcp) continue;
            const listener_addr = dns_resolve.parseIpLiteral(lst.address, lst.port) catch continue;
            if (!addressesOverlap(&metrics_addr, &listener_addr)) continue;

            reportError("global.metrics", "metrics 端口与 TCP 类 listener 冲突: address={s} port={d} listener={s}", .{ metrics.address, metrics.port, lst.name });
            return error.MetricsListenerBindConflict;
        }
    }
}

fn validateDnsPacketCache(path: []const u8, cache: anytype) !void {
    try validateCacheCapacity(path, cache.max_entries, cache.max_size);
    if (cache.max_ttl != 0 and cache.min_ttl > cache.max_ttl) {
        reportError(path, "min_ttl 不能大于 max_ttl（max_ttl=0 表示不限制）", .{});
        return error.InvalidCacheTtlRange;
    }
    if (cache.max_entry_size < wire.dns.framing.HEADER_BYTES or cache.max_entry_size > wire.dns.framing.MAX_PAYLOAD_BYTES) {
        reportError(path, "max_entry_size 必须在 {d} 到 {d} 之间", .{ wire.dns.framing.HEADER_BYTES, wire.dns.framing.MAX_PAYLOAD_BYTES });
        return error.InvalidCacheEntrySize;
    }
    if (cache.refresh_timeout_ms == 0) {
        reportError(path, "refresh_timeout_ms 必须大于 0", .{});
        return error.InvalidRuntimeLimit;
    }
    if (cache.prefetch_threshold) |threshold| {
        if (!(threshold >= 0.0 and threshold <= 1.0)) {
            reportError(path, "prefetch_threshold 必须在 0.0 到 1.0 之间", .{});
            return error.InvalidPrefetchThreshold;
        }
    }
}

const ParsedListenerBind = struct {
    addr: dns_resolve.Address,
    usage: TransportUsage,
};

pub fn validateListeners(cfg: *const types.Config, allocator: std.mem.Allocator, listener_name_set: *std.StringHashMap(void)) !void {
    const parsed_binds = try allocator.alloc(ParsedListenerBind, cfg.listeners.len);
    defer allocator.free(parsed_binds);

    for (cfg.listeners, 0..) |lst, i| {
        var pbuf: [common.MAX_PATH_BUF]u8 = undefined;
        const lpath = std.mem.print(&pbuf, "listeners[{d}]", .{i}) catch "listeners";

        if (lst.name.len == 0) {
            var pbuf2: [common.MAX_PATH_BUF]u8 = undefined;
            const p = common.formatPath(&pbuf2, lpath, "name", .{});
            reportError(p, "listener 名称不能为空", .{});
            return error.EmptyListenerName;
        }
        if (listener_name_set.contains(lst.name)) {
            var pbuf2: [common.MAX_PATH_BUF]u8 = undefined;
            const p = common.formatPath(&pbuf2, lpath, "name", .{});
            reportError(p, "重复的 listener 名称: {s}", .{lst.name});
            return error.DuplicateListenerName;
        }
        try listener_name_set.put(lst.name, {});

        if (lst.worker_count) |worker_count| {
            if (worker_count == 0) {
                var pbuf2: [common.MAX_PATH_BUF]u8 = undefined;
                const p = common.formatPath(&pbuf2, lpath, "worker_count", .{});
                reportError(p, "worker_count 必须大于 0", .{});
                return error.InvalidRuntimeLimit;
            }
            if (worker_count > runtime_limits.MAX_LISTENER_WORKER_COUNT) {
                var pbuf2: [common.MAX_PATH_BUF]u8 = undefined;
                const p = common.formatPath(&pbuf2, lpath, "worker_count", .{});
                reportError(p, "worker_count 不能大于 {d}", .{runtime_limits.MAX_LISTENER_WORKER_COUNT});
                return error.InvalidRuntimeLimit;
            }
        }
        if (lst.query_concurrency) |query_concurrency| {
            if (query_concurrency == 0) {
                var pbuf2: [common.MAX_PATH_BUF]u8 = undefined;
                const p = common.formatPath(&pbuf2, lpath, "query_concurrency", .{});
                reportError(p, "query_concurrency 必须大于 0", .{});
                return error.InvalidRuntimeLimit;
            }
            if (query_concurrency > runtime_limits.MAX_LISTENER_QUERY_CONCURRENCY) {
                var pbuf2: [common.MAX_PATH_BUF]u8 = undefined;
                const p = common.formatPath(&pbuf2, lpath, "query_concurrency", .{});
                reportError(p, "query_concurrency 不能大于 {d}", .{runtime_limits.MAX_LISTENER_QUERY_CONCURRENCY});
                return error.InvalidRuntimeLimit;
            }
        }

        const addr = dns_resolve.parseIpLiteral(lst.address, lst.port) catch {
            var pbuf2: [common.MAX_PATH_BUF]u8 = undefined;
            const p = common.formatPath(&pbuf2, lpath, "address", .{});
            reportError(p, "监听器地址格式非法（仅支持 IP/IPv6）: {s}", .{lst.address});
            return error.InvalidListenerAddress;
        };

        const protocol = dns_transport.Protocol.fromConfigString(lst.protocol) orelse {
            var pbuf2: [common.MAX_PATH_BUF]u8 = undefined;
            const p = common.formatPath(&pbuf2, lpath, "protocol", .{});
            reportError(p, "不支持的 listener 协议: {s}", .{lst.protocol});
            return error.UnsupportedListenerProtocol;
        };

        var usage: TransportUsage = undefined;
        if (protocol == .udp or protocol == .tcp) {
            if (lst.tls != null) {
                var pbuf2: [common.MAX_PATH_BUF]u8 = undefined;
                const p = common.formatPath(&pbuf2, lpath, "tls", .{});
                reportError(p, "UDP/TCP 监听器不支持 tls 配置: name={s}", .{lst.name});
                return error.UnexpectedTlsConfig;
            }
            usage = if (protocol == .udp) .{ .uses_udp = true } else .{ .uses_tcp = true };
        } else if (protocol == .dot or protocol == .doh or protocol == .doq) {
            const tls = lst.tls orelse {
                var pbuf2: [common.MAX_PATH_BUF]u8 = undefined;
                const p = common.formatPath(&pbuf2, lpath, "tls", .{});
                reportError(p, "DoT/DoH/DoQ 监听器缺少 tls 配置: name={s}", .{lst.name});
                return error.TLSConfigRequired;
            };

            if (tls.cert_file == null or tls.cert_file.?.len == 0) {
                var pbuf2: [common.MAX_PATH_BUF]u8 = undefined;
                const p = common.formatPath(&pbuf2, lpath, "tls.cert_file", .{});
                reportError(p, "监听器 TLS cert_file 不能为空: name={s}", .{lst.name});
                return error.TLSCertRequired;
            }

            if (tls.key_file == null or tls.key_file.?.len == 0) {
                var pbuf2: [common.MAX_PATH_BUF]u8 = undefined;
                const p = common.formatPath(&pbuf2, lpath, "tls.key_file", .{});
                reportError(p, "监听器 TLS key_file 不能为空: name={s}", .{lst.name});
                return error.TLSKeyRequired;
            }

            if (protocol == .doh) {
                usage = try validateDohAlpn(lpath, tls);
            } else {
                try validateNonDohAlpn(lpath, protocol, tls.alpn_protocols);
                usage = if (protocol == .dot) .{ .uses_tcp = true } else .{ .uses_udp = true };
            }

            if (tls.min_version) |min_ver| {
                const requires_tls13_only = protocol == .doq or (protocol == .doh and usage.uses_udp and !usage.uses_tcp);
                if (requires_tls13_only) {
                    if (!std.mem.eql(u8, min_ver, "1.3")) {
                        var pbuf2: [common.MAX_PATH_BUF]u8 = undefined;
                        const p = common.formatPath(&pbuf2, lpath, "tls.min_version", .{});
                        reportError(p, "DoQ 与仅 h3 的 DoH 监听器 TLS min_version 只能为 1.3，或省略后使用默认 TLS 1.3", .{});
                        return error.InvalidTlsMinVersion;
                    }
                } else if (!(std.mem.eql(u8, min_ver, "1.2") or std.mem.eql(u8, min_ver, "1.3"))) {
                    var pbuf2: [common.MAX_PATH_BUF]u8 = undefined;
                    const p = common.formatPath(&pbuf2, lpath, "tls.min_version", .{});
                    reportError(p, "监听器 TLS min_version 仅支持 1.2/1.3", .{});
                    return error.InvalidTlsMinVersion;
                }
            }
        } else {
            var pbuf2: [common.MAX_PATH_BUF]u8 = undefined;
            const p = common.formatPath(&pbuf2, lpath, "protocol", .{});
            reportError(p, "不支持的监听器协议: {s} (name={s})", .{ lst.protocol, lst.name });
            return error.UnsupportedListenerProtocol;
        }

        parsed_binds[i] = .{ .addr = addr, .usage = usage };
        for (parsed_binds[0..i], 0..) |prev, prev_idx| {
            if (!addressesOverlap(&addr, &prev.addr)) continue;
            const transport = if (usage.uses_tcp and prev.usage.uses_tcp)
                "tcp"
            else if (usage.uses_udp and prev.usage.uses_udp)
                "udp"
            else
                continue;

            const prev_lst = cfg.listeners[prev_idx];
            const hint = if (usage.uses_tcp and prev.usage.uses_tcp and protocol == .doh and dns_transport.Protocol.fromConfigString(prev_lst.protocol) == .doh)
                "。同一 TCP 地址和端口只配置一个 DoH 监听器，兼容两个版本可设置 tls.alpn_protocols = [\"h2\", \"http/1.1\"]"
            else
                "";
            reportError(
                lpath,
                "监听器绑定冲突（{s} {s}:{d}）：'{s}'({s}) 与 '{s}'({s}) 不能同时监听同一端口{s}",
                .{ transport, lst.address, lst.port, lst.name, lst.protocol, prev_lst.name, prev_lst.protocol, hint },
            );
            return error.ListenerBindConflict;
        }
    }
}
