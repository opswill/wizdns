// Shared TLS configuration for stream and QUIC listeners.

const std = @import("std");
const tls_transport = @import("context.zig");
const TLSContext = tls_transport.TLSContext;
const logger = @import("../../observability/logger.zig");

const SCOPE = "runtime.listener_tls";

pub const ListenerTlsInput = struct {
    cert_file: ?[]const u8 = null,
    key_file: ?[]const u8 = null,
    min_version: ?[]const u8 = null,
    alpn_protocols: ?[]const []const u8 = null,
};

pub fn fromConfigLike(tls_config: anytype) ListenerTlsInput {
    return .{
        .cert_file = tls_config.cert_file,
        .key_file = tls_config.key_file,
        .min_version = tls_config.min_version,
        .alpn_protocols = tls_config.alpn_protocols,
    };
}

pub fn buildServerTransportTlsConfig(
    tls_config: ListenerTlsInput,
    default_alpn: ?[]const []const u8,
    default_min_version: tls_transport.TLSVersion,
) !tls_transport.TLSConfig {
    return .{
        .cert_file = tls_config.cert_file,
        .key_file = tls_config.key_file,
        .insecure_skip_verify = true,
        .min_version = if (tls_config.min_version) |v|
            tls_transport.parseTlsVersionString(v) orelse return error.InvalidTlsMinVersion
        else
            default_min_version,
        .alpn_protocols = tls_config.alpn_protocols orelse default_alpn,
    };
}

pub fn initServerTlsContext(
    allocator: std.mem.Allocator,
    listener_name: []const u8,
    tls_config: ListenerTlsInput,
    default_alpn: ?[]const []const u8,
) !TLSContext {
    const transport_tls = try buildServerTransportTlsConfig(tls_config, default_alpn, .tls_1_2);

    var tls_ctx = try TLSContext.init(allocator, transport_tls, true);
    errdefer tls_ctx.deinit();

    var sid_ctx: [24]u8 = undefined;
    @memcpy(sid_ctx[0..8], "wizdns::");
    const listener_hash = std.hash.Wyhash.hash(0, listener_name);
    std.mem.writeInt(u64, sid_ctx[8..16], listener_hash, .little);
    const cert_hash = std.hash.Wyhash.hash(1, tls_config.cert_file orelse "");
    std.mem.writeInt(u64, sid_ctx[16..24], cert_hash, .little);

    // Scope session resumption to the listener name and certificate path.
    try tls_ctx.setSessionIdContext(&sid_ctx);
    logger.info(SCOPE, "listener TLS 上下文已初始化: listener={s} alpn={d}", .{ listener_name, if (transport_tls.alpn_protocols) |protocols| protocols.len else 0 });
    return tls_ctx;
}
