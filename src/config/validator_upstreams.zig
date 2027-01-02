// Upstream server and group validation helpers.

const std = @import("std");
const types = @import("types.zig");
const dns_resolve = @import("../platform/mod.zig").compat.dns_resolve;
const wire = @import("../wire/mod.zig");
const alpn = wire.alpn;
const dns_transport = wire.dns_transport;
const runtime_limits = @import("../runtime/limits.zig");
const common = @import("diagnostics.zig");
const validator_proxy = @import("validator_proxy.zig");

const SCOPE = "config.validator";

const UpstreamKind = enum { direct, proxied, group };
pub const UpstreamIndex = std.StringHashMap(UpstreamKind);

fn reportError(path: []const u8, comptime fmt: []const u8, args: anytype) void {
    common.reportLoadError(SCOPE, path, fmt, args);
}

fn resolveFixedDohVersion(alpn_protocols: ?[]const []const u8) ?alpn.DohVersion {
    const protocols = alpn_protocols orelse return null;

    var selected: ?alpn.DohVersion = null;
    for (protocols) |name| {
        const info = alpn.classifyDohVersion(name) orelse return null;
        if (selected) |existing| {
            if (existing != info.version) return null;
        } else {
            selected = info.version;
        }
    }
    return selected;
}

fn validateNonEmptyOptionalPath(value_opt: ?[]const u8, index: usize, comptime field: []const u8) !void {
    const value = value_opt orelse return;
    if (value.len == 0) {
        var pbuf: [common.MAX_PATH_BUF]u8 = undefined;
        const up_path = std.mem.print(&pbuf, "upstreams[{d}].server.tls.{s}", .{ index, field }) catch "upstreams";
        reportError(up_path, "TLS {s} 不能为空字符串", .{field});
        return error.InvalidUpstreamTlsConfig;
    }
}

fn validateServerTlsConfig(protocol_type: dns_transport.Protocol, tls: types.TLSConfig, index: usize) !void {
    inline for (.{ "server_name", "ca_file", "ca_path", "cert_file", "key_file" }) |field| {
        try validateNonEmptyOptionalPath(@field(tls, field), index, field);
    }

    if ((tls.cert_file != null) != (tls.key_file != null)) {
        var pbuf: [common.MAX_PATH_BUF]u8 = undefined;
        const up_path = std.mem.print(&pbuf, "upstreams[{d}].server.tls", .{index}) catch "upstreams";
        reportError(up_path, "mTLS cert_file 与 key_file 必须同时配置或同时省略", .{});
        return error.InvalidUpstreamTlsConfig;
    }

    if (tls.alpn_protocols) |protocols| {
        var pbuf: [common.MAX_PATH_BUF]u8 = undefined;
        const alpn_path = std.mem.print(&pbuf, "upstreams[{d}].server.tls.alpn_protocols", .{index}) catch "upstreams";
        if (protocols.len == 0) {
            reportError(alpn_path, "tls.alpn_protocols 不能为空数组", .{});
            return error.InvalidUpstreamTlsConfig;
        }
        for (protocols) |token| {
            if (token.len == 0 or token.len > 255) {
                reportError(alpn_path, "tls.alpn_protocols 每项长度必须在 1 到 255 字节之间", .{});
                return error.InvalidUpstreamTlsConfig;
            }
            if (protocol_type == .doh and alpn.classifyDohVersion(token) == null) {
                reportError(alpn_path, "protocol=doh 不支持的 ALPN 协议: {s}", .{token});
                return error.InvalidUpstreamTlsConfig;
            }
            if (protocol_type == .doq and !alpn.isDoq(token)) {
                reportError(alpn_path, "protocol=doq 时 tls.alpn_protocols 仅支持 doq: {s}", .{token});
                return error.InvalidUpstreamTlsConfig;
            }
        }
    }

    const min_ver = tls.min_version orelse return;

    var pbuf: [common.MAX_PATH_BUF]u8 = undefined;
    const up_path = std.mem.print(&pbuf, "upstreams[{d}].server.tls.min_version", .{index}) catch "upstreams";

    if (protocol_type == .doq) {
        if (!std.mem.eql(u8, min_ver, "1.3")) {
            reportError(up_path, "upstream protocol=doq 时，tls.min_version 只能为 1.3，或省略后使用默认 TLS 1.3", .{});
            return error.InvalidUpstreamTlsConfig;
        }
        return;
    }

    if (protocol_type == .doh) {
        const fixed_protocol = resolveFixedDohVersion(tls.alpn_protocols);
        if (fixed_protocol == .h3 and !std.mem.eql(u8, min_ver, "1.3")) {
            reportError(up_path, "upstream protocol=doh 且 tls.alpn_protocols 固定为 h3 时，tls.min_version 只能为 1.3，或省略后对 h3 使用默认 TLS 1.3", .{});
            return error.InvalidUpstreamTlsConfig;
        }
    }

    if (!types.isValidTlsMinVersion(min_ver)) {
        reportError(up_path, "TLS min_version 仅支持 1.0/1.1/1.2/1.3", .{});
        return error.InvalidUpstreamTlsConfig;
    }
}

pub fn serverRequiresBootstrap(server: @FieldType(types.Upstream, "server")) bool {
    const proxy = server.proxy orelse return false;
    if (!dns_resolve.isIpAddress(proxy.address)) return true;

    // SOCKS5 UDP ASSOCIATE replies may carry a domain-name relay address (ATYP_DOMAIN),
    // so any proxied server that can use UDP/QUIC needs a bootstrap resolver.
    const protocol_type = dns_transport.Protocol.fromConfigString(server.protocol) orelse return false;
    return switch (protocol_type) {
        .udp, .doq, .doh3 => true,
        .tcp, .dot, .doh1, .doh2 => false,
        .doh => dohAllowsH3(server.tls),
    };
}

fn dohAllowsH3(tls_opt: ?types.TLSConfig) bool {
    const tls = tls_opt orelse return true;
    const protocols = tls.alpn_protocols orelse return true;
    for (protocols) |token| {
        if (alpn.classifyDohVersion(token)) |info| {
            if (info.version == .h3) return true;
        }
    }
    return false;
}

fn remoteResourceRequiresBootstrap(src: types.RemoteSource) bool {
    if (src.proxy) |proxy| {
        return !dns_resolve.isIpAddress(proxy.address);
    }
    const uri = std.Uri.parse(src.url) catch return false;
    var host_buf: [512]u8 = undefined;
    const host_raw = wire.http_authority.uriHost(uri, &host_buf) catch return true;
    return !dns_resolve.isIpAddress(host_raw);
}

pub fn requiresBootstrapUpstream(cfg: *const types.Config) bool {
    for (cfg.upstreams) |up| {
        if (up == .server and serverRequiresBootstrap(up.server)) return true;
    }
    for (cfg.resources) |res| {
        if (res.source == .remote and remoteResourceRequiresBootstrap(res.source.remote)) return true;
    }
    return false;
}

pub fn validateUpstreams(cfg: *const types.Config, index: *UpstreamIndex) !void {
    const has_direct_server = try validateNames(cfg, index);
    try validateServers(cfg);
    try validateGroups(cfg, index);
    try validateDefaultAndBootstrap(cfg, index);

    if (!has_direct_server and requiresBootstrapUpstream(cfg)) {
        reportError("upstreams", "当前配置存在需要域名解析的 SOCKS5 代理或远程资源，必须至少配置一个不使用 proxy 的 upstream.server，作为 bootstrap 上游", .{});
        return error.NoDirectServerUpstream;
    }
}

fn validateDefaultAndBootstrap(cfg: *const types.Config, index: *const UpstreamIndex) !void {
    if (cfg.default_upstream) |name| {
        if (!index.contains(name)) {
            reportError("default_upstream", "引用的 upstream 不存在: {s}", .{name});
            return error.UpstreamNotFound;
        }
    }

    const bootstrap_name = cfg.bootstrap_upstream orelse return;
    const bootstrap_info = index.get(bootstrap_name) orelse {
        reportError("bootstrap_upstream", "引用的 upstream 不存在: {s}", .{bootstrap_name});
        return error.UpstreamNotFound;
    };
    if (bootstrap_info == .group) {
        reportError("bootstrap_upstream", "bootstrap_upstream 必须引用 upstream.server，不能引用 group: {s}", .{bootstrap_name});
        return error.InvalidBootstrapUpstream;
    }
    if (bootstrap_info != .direct) {
        reportError("bootstrap_upstream", "bootstrap_upstream 必须引用不使用 proxy 的 upstream.server: {s}", .{bootstrap_name});
        return error.InvalidBootstrapUpstream;
    }
}

fn validateNames(cfg: *const types.Config, index: *UpstreamIndex) !bool {
    var has_direct_server = false;
    for (cfg.upstreams, 0..) |up, i| {
        const name = switch (up) {
            .server => |s| s.name,
            .group => |g| g.name,
        };

        if (name.len == 0) {
            var pbuf: [common.MAX_PATH_BUF]u8 = undefined;
            const up_path = std.mem.print(&pbuf, "upstreams[{d}].name", .{i}) catch "upstreams";
            reportError(up_path, "upstream 名称不能为空", .{});
            return error.EmptyUpstreamName;
        }
        if (index.contains(name)) {
            var pbuf: [common.MAX_PATH_BUF]u8 = undefined;
            const up_path = std.mem.print(&pbuf, "upstreams[{d}]", .{i}) catch "upstreams";
            reportError(up_path, "重复的 upstream 名称: {s}", .{name});
            return error.DuplicateName;
        }
        const kind: UpstreamKind = switch (up) {
            .server => |server| if (server.proxy == null) .direct else .proxied,
            .group => .group,
        };
        if (kind == .direct) has_direct_server = true;
        try index.put(name, kind);
    }
    return has_direct_server;
}

fn validateServers(cfg: *const types.Config) !void {
    for (cfg.upstreams, 0..) |up, i| {
        if (up != .server) continue;
        const s = up.server;

        if (s.port == 0) {
            var pbuf: [common.MAX_PATH_BUF]u8 = undefined;
            const up_path = std.mem.print(&pbuf, "upstreams[{d}].server.port", .{i}) catch "upstreams";
            reportError(up_path, "upstream server port 必须大于 0", .{});
            return error.InvalidUpstreamPort;
        }

        if (s.timeout) |timeout| {
            if (timeout == 0) {
                var pbuf: [common.MAX_PATH_BUF]u8 = undefined;
                const up_path = std.mem.print(&pbuf, "upstreams[{d}].server.timeout", .{i}) catch "upstreams";
                reportError(up_path, "upstream server timeout 必须大于 0（单位毫秒）", .{});
                return error.InvalidUpstreamTimeout;
            }
        }

        if (s.query_concurrency) |query_concurrency| {
            if (query_concurrency == 0) {
                var pbuf: [common.MAX_PATH_BUF]u8 = undefined;
                const up_path = std.mem.print(&pbuf, "upstreams[{d}].server.query_concurrency", .{i}) catch "upstreams";
                reportError(up_path, "query_concurrency 必须大于 0", .{});
                return error.InvalidRuntimeLimit;
            }
            if (query_concurrency > runtime_limits.MAX_UPSTREAM_QUERY_CONCURRENCY) {
                var pbuf: [common.MAX_PATH_BUF]u8 = undefined;
                const up_path = std.mem.print(&pbuf, "upstreams[{d}].server.query_concurrency", .{i}) catch "upstreams";
                reportError(up_path, "query_concurrency 不能大于 {d}", .{runtime_limits.MAX_UPSTREAM_QUERY_CONCURRENCY});
                return error.InvalidRuntimeLimit;
            }
        }

        const protocol_type = dns_transport.Protocol.fromConfigString(s.protocol) orelse {
            var pbuf: [common.MAX_PATH_BUF]u8 = undefined;
            const up_path = std.mem.print(&pbuf, "upstreams[{d}].server.protocol", .{i}) catch "upstreams";
            reportError(up_path, "不支持的 upstream server 协议: {s}", .{s.protocol});
            return error.UnsupportedUpstreamProtocol;
        };

        if (protocol_type.requiresTLS()) {
            if (s.tls) |tls| {
                try validateServerTlsConfig(protocol_type, tls, i);
            }
        } else if (s.tls != null) {
            var pbuf: [common.MAX_PATH_BUF]u8 = undefined;
            const up_path = std.mem.print(&pbuf, "upstreams[{d}].server.tls", .{i}) catch "upstreams";
            reportError(up_path, "UDP/TCP 上游不支持 tls 配置", .{});
            return error.InvalidUpstreamTlsConfig;
        }

        if (s.address.len == 0) {
            var pbuf: [common.MAX_PATH_BUF]u8 = undefined;
            const up_path = std.mem.print(&pbuf, "upstreams[{d}].server.address", .{i}) catch "upstreams";
            reportError(up_path, "upstream server 地址不能为空", .{});
            return error.InvalidUpstreamAddress;
        }
        _ = dns_resolve.parseIpLiteral(s.address, s.port) catch {
            var pbuf: [common.MAX_PATH_BUF]u8 = undefined;
            const up_path = std.mem.print(&pbuf, "upstreams[{d}].server.address", .{i}) catch "upstreams";
            reportError(up_path, "upstream server 地址仅支持 IPv4/IPv6；若 proxy.address 使用域名，会由 bootstrap_upstream 解析: {s}", .{s.address});
            return error.InvalidUpstreamAddress;
        };

        try validateServerProxy(s.proxy, i);
    }
}

fn validateServerProxy(proxy_opt: ?types.ProxyConfig, index: usize) !void {
    const proxy = proxy_opt orelse return;
    var path_buf: [common.MAX_PATH_BUF]u8 = undefined;
    const path = std.mem.print(&path_buf, "upstreams[{d}].server.proxy", .{index}) catch "upstreams";
    try validator_proxy.validate(proxy, path);
}

fn validateGroups(cfg: *const types.Config, index: *const UpstreamIndex) !void {
    for (cfg.upstreams, 0..) |up, i| {
        if (up != .group) continue;

        var pbuf: [common.MAX_PATH_BUF]u8 = undefined;
        const group_path = std.mem.print(&pbuf, "upstreams[{d}].group", .{i}) catch "upstreams";

        if (!types.isValidUpstreamStrategy(up.group.strategy)) {
            var pbuf2: [common.MAX_PATH_BUF]u8 = undefined;
            const p = common.formatPath(&pbuf2, group_path, "strategy", .{});
            reportError(p, "Group '{s}' 使用了无效的 strategy: {s}", .{ up.group.name, up.group.strategy });
            return error.InvalidStrategy;
        }

        if (up.group.members.len < 2) {
            var pbuf2: [common.MAX_PATH_BUF]u8 = undefined;
            const p = common.formatPath(&pbuf2, group_path, "members", .{});
            reportError(p, "Group '{s}' 的 members 至少需要 2 个 upstream.server", .{up.group.name});
            return error.InvalidGroupMembers;
        }

        for (up.group.members, 0..) |m_name, mi| {
            for (up.group.members[0..mi]) |previous_name| {
                if (std.mem.eql(u8, previous_name, m_name)) {
                    var buf: [common.MAX_PATH_BUF]u8 = undefined;
                    const p = common.formatPath(&buf, group_path, "members[{d}]", .{mi});
                    reportError(p, "Group '{s}' 包含重复的 upstream.server: {s}", .{ up.group.name, m_name });
                    return error.InvalidGroupMembers;
                }
            }
            const member_info = index.get(m_name) orelse {
                var buf: [common.MAX_PATH_BUF]u8 = undefined;
                const p = common.formatPath(&buf, group_path, "members[{d}]", .{mi});
                reportError(p, "Group '{s}' 引用了不存在的上游: {s}", .{ up.group.name, m_name });
                return error.InvalidReference;
            };

            if (member_info == .group) {
                var buf: [common.MAX_PATH_BUF]u8 = undefined;
                const p = common.formatPath(&buf, group_path, "members[{d}]", .{mi});
                reportError(p, "Group '{s}' 的 members 只能引用 upstream.server，不能引用 group: {s}", .{ up.group.name, m_name });
                return error.InvalidReference;
            }
        }
    }
}
