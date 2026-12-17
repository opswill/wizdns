// Upstream resolver protocol, TLS, proxy, and driver config derivation.

const config = @import("../../config/mod.zig");
const logger = @import("../../observability/logger.zig");
const protocols = @import("../../outbound/dns_client/protocol.zig");
const socks5 = @import("../../transport/socks5/mod.zig");
const tls_context = @import("../../transport/tls/context.zig");
const dns_transport = @import("../../wire/mod.zig").dns_transport;

const SCOPE = "upstream.resolver";
pub const DEFAULT_REQUEST_TIMEOUT_MS: u32 = 3000;

pub const DerivedConfig = struct {
    protocol_type: dns_transport.Protocol,
    display_protocol_type: dns_transport.Protocol,
    protocol_config: protocols.ProtocolConfig,
};

pub fn derive(
    name: []const u8,
    protocol_str: []const u8,
    address: []const u8,
    port: u16,
    tls_config: ?config.types.TLSConfig,
    proxy_config: ?config.types.ProxyConfig,
    proxy_resolver: ?socks5.ProxyAddressResolver,
    timeout_ms: ?u32,
) !DerivedConfig {
    const requested_alpn = if (tls_config) |tls| tls.alpn_protocols else null;
    const resolved_protocol_type = dns_transport.Protocol.fromConfigString(protocol_str) orelse {
        logger.err(SCOPE, "Unsupported protocol: {s}", .{protocol_str});
        return error.UnsupportedProtocol;
    };
    const is_doh = resolved_protocol_type == .doh;
    const preferred_doh_selection = if (is_doh)
        (protocols.selectDohUpstream(requested_alpn) orelse {
            logger.err(SCOPE, "DoH 上游缺少可用 ALPN: protocol={s}", .{protocol_str});
            return error.UnsupportedProtocol;
        })
    else
        null;
    const protocol_type = if (preferred_doh_selection) |selection| selection.protocol else resolved_protocol_type;
    const driver_protocol_type: dns_transport.Protocol = if (is_doh) .doh else resolved_protocol_type;
    const display_protocol_type: dns_transport.Protocol = if (is_doh) .doh else resolved_protocol_type;

    var proto_tls_config: ?tls_context.TLSConfig = null;
    if (driver_protocol_type.requiresTLS()) {
        if (tls_config) |tls| {
            var min_version = tls_context.TLSVersion.tls_1_2;
            if (tls.min_version) |min_ver_str| {
                min_version = tls_context.parseTlsVersionString(min_ver_str) orelse return error.InvalidTlsMinVersion;
            }

            proto_tls_config = .{
                .server_name = tls.server_name,
                .ca_file = tls.ca_file,
                .ca_path = tls.ca_path,
                .cert_file = tls.cert_file,
                .key_file = tls.key_file,
                .insecure_skip_verify = tls.insecure_skip_verify,
                .min_version = min_version,
                .alpn_protocols = tls.alpn_protocols,
            };
        } else {
            proto_tls_config = .{};

            logger.info(SCOPE, "为上游 '{s}' 自动生成默认 TLS 配置 (server_name={s}, verify=enabled)", .{
                name,
                "(未配置)",
            });
        }
    }

    const proto_proxy_config: ?socks5.ProxyConfig = if (proxy_config) |p| .{
        .address = p.address,
        .port = p.port,
        .username = p.username,
        .password = p.password,
        .resolver = proxy_resolver,
    } else null;

    var derived: DerivedConfig = .{
        .protocol_type = protocol_type,
        .display_protocol_type = display_protocol_type,
        .protocol_config = .{
            .protocol = driver_protocol_type,
            .address = address,
            .port = port,
            .tls_config = proto_tls_config,
            .proxy = proto_proxy_config,
            .timeout_ms = timeout_ms orelse DEFAULT_REQUEST_TIMEOUT_MS,
        },
    };
    if (is_doh) {
        if (protocols.fixedDohConfig(derived.protocol_config)) |fixed| derived.protocol_config = fixed;
    }
    return derived;
}
