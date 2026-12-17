// outbound/dns_client/protocol.zig - 出站 DNS client 协议类型与配置

const request_tracker = @import("async_request_tracker.zig");
const socks5 = @import("../../transport/socks5/mod.zig");
const tls_context = @import("../../transport/tls/context.zig");
const wire = @import("../../wire/mod.zig");
const alpn = wire.alpn;
const dns_transport = wire.dns_transport;

pub const DohUpstreamSelection = struct {
    protocol: dns_transport.Protocol,
    alpn: []const u8,
};

pub fn selectDohUpstream(alpn_protocols: ?[]const []const u8) ?DohUpstreamSelection {
    if (alpn_protocols) |protocols| {
        for (protocols) |alpn_name| {
            const info = alpn.classifyDohVersion(alpn_name) orelse continue;
            return .{
                .protocol = dohProtocolForVersion(info.version),
                .alpn = info.canonical_alpn,
            };
        }
        return null;
    }
    return .{ .protocol = .doh2, .alpn = alpn.HTTP2 };
}

pub fn resolveFixedDohProtocol(alpn_protocols: ?[]const []const u8) ?dns_transport.Protocol {
    const protocols = alpn_protocols orelse return null;

    var selected: ?dns_transport.Protocol = null;
    for (protocols) |alpn_name| {
        const info = alpn.classifyDohVersion(alpn_name) orelse return null;
        const current = dohProtocolForVersion(info.version);

        if (selected) |existing| {
            if (existing != current) return null;
        } else {
            selected = current;
        }
    }

    return selected;
}

pub fn fixedDohConfig(config: ProtocolConfig) ?ProtocolConfig {
    const fixed_protocol = resolveFixedDohProtocol(if (config.tls_config) |tls| tls.alpn_protocols else null) orelse return null;
    var fixed = config;
    fixed.protocol = fixed_protocol;
    if (fixed.tls_config) |*tls| {
        tls.alpn_protocols = singletonAlpnSliceForProtocol(fixed_protocol);
        if (fixed_protocol == .doh3) tls.min_version = .tls_1_3;
    }
    return fixed;
}

pub fn singletonAlpnSliceForProtocol(protocol: dns_transport.Protocol) ?[]const []const u8 {
    return switch (protocol) {
        .doh1 => alpn.DOH1_ALPN[0..],
        .doh2 => alpn.DOH2_ALPN[0..],
        .doh3 => alpn.DOH3_ALPN[0..],
        else => null,
    };
}

fn dohProtocolForVersion(version: alpn.DohVersion) dns_transport.Protocol {
    return switch (version) {
        .http1 => .doh1,
        .h2 => .doh2,
        .h3 => .doh3,
    };
}

/// Common protocol configuration
pub const ProtocolConfig = struct {
    protocol: dns_transport.Protocol,
    address: []const u8,
    port: u16,
    tls_config: ?tls_context.TLSConfig = null,
    proxy: ?socks5.ProxyConfig = null,
    timeout_ms: u32 = 5000,
    /// UDP slots or standalone request slots when no shared object store is supplied.
    request_capacity: usize = 0,
    /// Shared UDP records and socket-local identity indexes.
    udp_storage: ?*@import("udp/state.zig").Storage = null,
    /// Shared protocol objects; retained until delivery and all transport borrows end.
    request_objects: ?*@import("request_objects.zig").Storage = null,
    /// Shared server records; borrowed until every driver has been destroyed.
    request_storage: ?*request_tracker.Records(request_tracker.Record).Storage = null,
    /// Negotiation snapshots shared by all auto drivers in one server.
    negotiation_storage: ?*@import("doh/auto/requests.zig").Requests.Storage = null,
    /// Runtime owner only; must outlive the driver and all its transport resources.
    socket_retirement: ?@import("../../runtime/socket_retirement.zig").Sink = null,

    pub fn validate(self: ProtocolConfig) !void {
        if (self.protocol.requiresTLS() and self.tls_config == null) {
            return error.TLSConfigRequired;
        }
    }
};
