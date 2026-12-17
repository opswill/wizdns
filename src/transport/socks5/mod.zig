// transport/socks5/mod.zig - SOCKS5 transport exports.

const address = @import("address.zig");
const tcp = @import("tcp.zig");
const udp = @import("udp.zig");

pub const ProxyAddressResolver = address.ProxyAddressResolver;
pub const ProxyConfig = address.ProxyConfig;
pub const SOCKS5_UDP_PACKET_CAPACITY = address.SOCKS5_UDP_PACKET_CAPACITY;
pub const MAX_SOCKS5_UDP_PAYLOAD = address.MAX_SOCKS5_UDP_PAYLOAD;
pub const AUTH_REQUEST_MAX = address.AUTH_REQUEST_MAX;

pub const resolveProxyAddress = address.resolveProxyAddress;
pub const buildMethodRequest = address.buildMethodRequest;
pub const buildAuthRequest = address.buildAuthRequest;

pub const connectViaSocks5 = tcp.connectViaSocks5;
pub const connectViaSocks5Host = tcp.connectViaSocks5Host;
pub const AsyncNegotiation = @import("negotiation.zig").AsyncNegotiation;

pub const UdpAssociate = udp.UdpAssociate;
pub const isDiscardableUdpError = udp.isDiscardableUdpError;
pub const deriveRelayFromPeer = udp.deriveRelayFromPeer;
pub const beginUdpAssociate = udp.beginUdpAssociate;
pub const beginUdpAssociateResolved = udp.beginUdpAssociateResolved;
