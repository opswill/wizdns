// wire/alpn.zig - ALPN protocol tokens and direction-neutral classification.

const std = @import("std");

pub const DohVersions = struct { http1: bool = false, http2: bool = false, http3: bool = false };

pub const HTTP1 = "http/1.1";
pub const HTTP2 = "h2";
pub const HTTP3 = "h3";
pub const DOQ = "doq";

pub const DEFAULT_DOH_STREAM_ALPN = [_][]const u8{ HTTP2, HTTP1 };
pub const DOH1_ALPN = [_][]const u8{HTTP1};
pub const DOH2_ALPN = [_][]const u8{HTTP2};
pub const DOH3_ALPN = [_][]const u8{HTTP3};
pub const DOQ_TLS_WIRE_LIST = "\x03" ++ DOQ;

pub const DohVersion = enum(u8) {
    http1,
    h2,
    h3,
};

pub const DohVersionInfo = struct {
    version: DohVersion,
    canonical_alpn: []const u8,
};

pub fn classifyDohVersion(alpn_name: []const u8) ?DohVersionInfo {
    if (std.mem.eql(u8, alpn_name, HTTP1)) return .{ .version = .http1, .canonical_alpn = HTTP1 };
    if (std.mem.eql(u8, alpn_name, HTTP2)) return .{ .version = .h2, .canonical_alpn = HTTP2 };
    if (isHttp3(alpn_name)) return .{ .version = .h3, .canonical_alpn = HTTP3 };
    return null;
}

pub fn dohVersionToProtocolToken(version: DohVersion) []const u8 {
    return switch (version) {
        .http1 => HTTP1,
        .h2 => HTTP2,
        .h3 => HTTP3,
    };
}

pub fn listenerDohSupportsStream(alpn_protocols: ?[]const []const u8) bool {
    const protocols = alpn_protocols orelse return true;
    for (protocols) |alpn_name| {
        const info = classifyDohVersion(alpn_name) orelse continue;
        if (info.version == .http1 or info.version == .h2) return true;
    }
    return false;
}

pub fn listenerDohSupportsH3(alpn_protocols: ?[]const []const u8) bool {
    const protocols = alpn_protocols orelse return false;
    for (protocols) |alpn_name| {
        const info = classifyDohVersion(alpn_name) orelse continue;
        if (info.version == .h3) return true;
    }
    return false;
}

pub fn firstOfferedMatching(wire_list: []const u8, comptime matches: anytype) ?[]const u8 {
    var i: usize = 0;
    while (i < wire_list.len) {
        const n = wire_list[i];
        i += 1;
        if (i + n > wire_list.len) return null;
        const offered = wire_list[i .. i + n];
        if (matches(offered)) return offered;
        i += n;
    }
    return null;
}

pub fn isHttp1(alpn_name: []const u8) bool {
    return std.mem.eql(u8, alpn_name, HTTP1);
}

pub fn isHttp2(alpn_name: []const u8) bool {
    return std.mem.eql(u8, alpn_name, HTTP2);
}

pub fn isHttp3(alpn_name: []const u8) bool {
    return std.mem.eql(u8, alpn_name, HTTP3) or std.mem.startsWith(u8, alpn_name, "h3-");
}

pub fn isDoq(alpn_name: []const u8) bool {
    return std.mem.eql(u8, alpn_name, DOQ);
}
