// ingress/doh/stream/router.zig - ALPN route decisions for DoH stream protocols.

const std = @import("std");
const alpn = @import("../../../wire/mod.zig").alpn;

pub const Route = enum {
    http1,
    http2,
};

/// Select TCP protocols in configured order; HTTP/3 belongs to the QUIC listener.
/// The result borrows buffer/configured strings, or the static defaults.
pub fn streamAlpn(protocols: ?[]const []const u8, buffer: *[2][]const u8) []const []const u8 {
    const configured = protocols orelse return &alpn.DEFAULT_DOH_STREAM_ALPN;
    var count: usize = 0;
    for (configured) |name| {
        if (!alpn.isHttp1(name) and !alpn.isHttp2(name)) continue;
        var duplicate = false;
        for (buffer[0..count]) |existing| {
            if (std.mem.eql(u8, existing, name)) duplicate = true;
        }
        if (duplicate) continue;
        buffer[count] = name;
        count += 1;
    }
    return buffer[0..count];
}

pub fn routeAlpn(selected_alpn: ?[]const u8) Route {
    if (selected_alpn) |name| {
        if (alpn.isHttp2(name)) return .http2;
    }
    return .http1;
}
