// DoH auto protocol candidate ordering and fallback rules.

const std = @import("std");
const async_driver = @import("../../async_driver.zig");
const protocol = @import("../../protocol.zig");
const wire = @import("../../../../wire/mod.zig");
const alpn = wire.alpn;
const dns_transport = wire.dns_transport;

pub const Candidate = struct {
    protocol: dns_transport.Protocol,
    driver: ?async_driver.AsyncDriver = null,
    alpn_protocols: ?[]const []const u8 = null,
};

pub fn build(allocator: std.mem.Allocator, config: protocol.ProtocolConfig) ![]Candidate {
    const tls_config = config.tls_config orelse return error.TLSConfigRequired;
    const offered_alpn = tls_config.alpn_protocols orelse alpn.DEFAULT_DOH_STREAM_ALPN[0..];

    var ordered_versions = std.ArrayList(alpn.DohVersion).empty;
    defer ordered_versions.deinit(allocator);

    for (offered_alpn) |alpn_name| {
        const info = alpn.classifyDohVersion(alpn_name) orelse continue;
        var seen = false;
        for (ordered_versions.items) |existing| {
            if (existing == info.version) {
                seen = true;
                break;
            }
        }
        if (!seen) try ordered_versions.append(allocator, info.version);
    }

    if (ordered_versions.items.len == 0) return error.UnsupportedProtocol;

    const candidates = try allocator.alloc(Candidate, ordered_versions.items.len);
    var initialized: usize = 0;
    errdefer {
        for (candidates[0..initialized]) |candidate| {
            if (candidate.alpn_protocols) |protocols| allocator.free(protocols);
        }
        allocator.free(candidates);
    }

    for (ordered_versions.items, 0..) |version, idx| {
        candidates[idx] = .{
            .protocol = switch (version) {
                .http1 => .doh1,
                .h2 => .doh2,
                .h3 => .doh3,
            },
            .alpn_protocols = try buildCandidateAlpnList(allocator, ordered_versions.items, idx),
        };
        initialized += 1;
    }

    return candidates;
}

pub fn deinit(allocator: std.mem.Allocator, candidates: []Candidate) void {
    for (candidates) |candidate| {
        if (candidate.driver) |driver| driver.deinit();
        if (candidate.alpn_protocols) |protocols| allocator.free(protocols);
    }
    allocator.free(candidates);
}

pub fn protocolConfig(base_config: protocol.ProtocolConfig, candidate: Candidate) !protocol.ProtocolConfig {
    var proto_cfg = base_config;
    proto_cfg.protocol = candidate.protocol;
    const tls = if (proto_cfg.tls_config) |*config| config else return error.TLSConfigRequired;
    tls.alpn_protocols = candidate.alpn_protocols;
    if (candidate.protocol == .doh3) tls.min_version = .tls_1_3;
    return proto_cfg;
}

pub fn nextIndex(candidates: []const Candidate, current_idx: usize, err: anyerror) ?usize {
    const next = current_idx + 1;
    if (next >= candidates.len) return null;
    const negotiated: dns_transport.Protocol = switch (err) {
        error.UnsupportedProtocol => return next,
        error.AlpnNegotiatedHttp1 => .doh1,
        error.AlpnNegotiatedH2 => .doh2,
        else => return null,
    };
    for (candidates[next..], next..) |candidate, idx| {
        if (candidate.protocol == negotiated) return idx;
    }
    return null;
}

fn buildCandidateAlpnList(allocator: std.mem.Allocator, ordered_versions: []const alpn.DohVersion, start_idx: usize) ![]const []const u8 {
    if (ordered_versions[start_idx] == .h3) {
        const list = try allocator.alloc([]const u8, 1);
        list[0] = alpn.HTTP3;
        return list;
    }

    var count: usize = 0;
    for (ordered_versions[start_idx..]) |version| {
        if (version != .h3) count += 1;
    }

    const list = try allocator.alloc([]const u8, count);
    var out_idx: usize = 0;
    for (ordered_versions[start_idx..]) |version| {
        if (version == .h3) continue;
        list[out_idx] = alpn.dohVersionToProtocolToken(version);
        out_idx += 1;
    }
    return list;
}
