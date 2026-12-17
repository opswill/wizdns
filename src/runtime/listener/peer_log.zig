// runtime/listener/peer_log.zig - listener peer address formatting and open logs
const logger = @import("../../observability/logger.zig");
const dns_resolve = @import("../../platform/mod.zig").compat.dns_resolve;

pub fn formatAddressText(
    buf: *[dns_resolve.address_text_max_len]u8,
    addr: *const dns_resolve.Address,
) []const u8 {
    return dns_resolve.formatAddress(buf, addr) catch "<unknown>";
}

pub fn logConnectionOpened(
    scope: []const u8,
    protocol_label: []const u8,
    peer_addr: dns_resolve.Address,
) void {
    if (!logger.wouldLog(.debug)) return;
    var peer_addr_buf: [dns_resolve.address_text_max_len]u8 = undefined;
    const peer_addr_str = formatAddressText(&peer_addr_buf, &peer_addr);
    logger.debug(scope, "连接已建立: protocol={s} peer={s}", .{ protocol_label, peer_addr_str });
}
