// transport/tls/listener_config.zig - 入站 TLS listener 会话装配辅助

const std = @import("std");
const tls_transport = @import("context.zig");
const TLSContext = @import("context.zig").TLSContext;
const logger = @import("../../observability/logger.zig");

const SCOPE = "runtime.listener_tls";

/// runtime 层使用的中立 TLS 输入类型。
///
/// 注意：这里故意不依赖 config.types，避免 runtime 反向耦合到应用层配置模块。
pub const ListenerTlsInput = struct {
    cert_file: ?[]const u8 = null,
    key_file: ?[]const u8 = null,
    min_version: ?[]const u8 = null,
    alpn_protocols: ?[]const []const u8 = null,
};

/// 将调用侧（通常是 config.types.ListenerTLSConfig）映射为 runtime 中立类型。
pub fn fromConfigLike(tls_config: anytype) ListenerTlsInput {
    return .{
        .cert_file = tls_config.cert_file,
        .key_file = tls_config.key_file,
        .min_version = tls_config.min_version,
        .alpn_protocols = tls_config.alpn_protocols,
    };
}

///
/// - listener 层的服务端 TLS 语义在 stream/QUIC 间应保持一致。
/// - 这里统一把 ListenerTLSConfig 解释为 transport 层 TLSConfig，
///   由调用方再叠加各协议自己的 QUIC/ngtcp2/ALPN 细节。
pub fn buildServerTransportTlsConfig(
    tls_config: ListenerTlsInput,
    default_alpn: ?[]const []const u8,
    default_min_version: tls_transport.TLSVersion,
) !tls_transport.TLSConfig {
    var tls_cfg = tls_config;
    if (tls_cfg.alpn_protocols == null) {
        tls_cfg.alpn_protocols = default_alpn;
    }

    return .{
        .cert_file = tls_cfg.cert_file,
        .key_file = tls_cfg.key_file,
        // listener 不支持 mTLS；服务端不校验客户端证书。
        .insecure_skip_verify = true,
        .min_version = if (tls_cfg.min_version) |v|
            tls_transport.parseTlsVersionString(v) orelse return error.InvalidTlsMinVersion
        else
            default_min_version,
        .alpn_protocols = tls_cfg.alpn_protocols,
    };
}

///
/// - stream listener 的服务端 TLS 初始化语义在 DoT/DoH 间完全一致。
/// - 这里复用共享的 ListenerTLSConfig -> TLSConfig 解释逻辑，避免与 QUIC listener 分叉。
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

    // 显式设置稳定的 session_id_context，避免服务端恢复语义依赖库默认空上下文。
    // 这里用 listener 名称和证书路径派生固定字节串，既稳定又能在不同监听器/证书间做隔离。
    try tls_ctx.setSessionIdContext(&sid_ctx);
    logger.info(SCOPE, "listener TLS 上下文已初始化: listener={s} alpn={d}", .{ listener_name, if (transport_tls.alpn_protocols) |protocols| protocols.len else 0 });
    return tls_ctx;
}
