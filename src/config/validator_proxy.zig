// Validates SOCKS5 endpoint and authentication settings for both config owners.

const std = @import("std");
const diagnostics = @import("diagnostics.zig");
const dns_resolve = @import("../platform/mod.zig").compat.dns_resolve;

const SCOPE = "config.validator";

pub fn validate(proxy: anytype, path: []const u8) !void {
    var path_buf: [diagnostics.MAX_PATH_BUF]u8 = undefined;
    if (proxy.address.len == 0 or !isValidAddress(proxy.address)) {
        diagnostics.reportLoadError(SCOPE, diagnostics.formatPath(&path_buf, path, "address", .{}), "proxy 地址必须是合法的 IP 或域名", .{});
        return error.InvalidProxyAddress;
    }
    if (proxy.port == 0) {
        diagnostics.reportLoadError(SCOPE, diagnostics.formatPath(&path_buf, path, "port", .{}), "proxy.port 必须大于 0", .{});
        return error.InvalidProxyPort;
    }
    if ((proxy.username == null) != (proxy.password == null)) {
        diagnostics.reportLoadError(SCOPE, path, "proxy.username 与 proxy.password 必须同时配置或同时省略", .{});
        return error.InvalidProxyAuthConfig;
    }
    inline for (.{ "username", "password" }) |field| {
        if (@field(proxy, field)) |value| {
            if (value.len == 0 or value.len > 255) {
                diagnostics.reportLoadError(SCOPE, diagnostics.formatPath(&path_buf, path, field, .{}), "SOCKS5 凭据必须为 1 到 255 字节", .{});
                return error.InvalidProxyAuthConfig;
            }
        }
    }
}

fn isValidAddress(address: []const u8) bool {
    if (dns_resolve.isIpAddress(address)) return true;
    std.Io.net.HostName.validate(address) catch return false;
    return true;
}
