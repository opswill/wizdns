// upstream/resolver/protocol_config_owner.zig - owns resolver protocol config allocations.

const std = @import("std");
const protocols = @import("../../outbound/dns_client/protocol.zig");
const socks5 = @import("../../transport/socks5/mod.zig");
const tls_context = @import("../../transport/tls/context.zig");

pub fn clone(allocator: std.mem.Allocator, src: protocols.ProtocolConfig) !protocols.ProtocolConfig {
    var dst = src;
    dst.address = try allocator.dupe(u8, src.address);
    errdefer allocator.free(dst.address);

    dst.tls_config = if (src.tls_config) |tls| try cloneTlsConfig(allocator, tls) else null;
    errdefer if (dst.tls_config) |*tls| freeTlsConfig(allocator, tls);
    dst.proxy = if (src.proxy) |proxy| try cloneProxyConfig(allocator, proxy) else null;
    return dst;
}

pub fn free(allocator: std.mem.Allocator, config_ptr: *protocols.ProtocolConfig) void {
    allocator.free(config_ptr.address);
    if (config_ptr.tls_config) |*tls| freeTlsConfig(allocator, tls);
    if (config_ptr.proxy) |*proxy| freeProxyConfig(allocator, proxy);
    config_ptr.* = .{ .protocol = .udp, .address = "", .port = 0 };
}

fn cloneTlsConfig(allocator: std.mem.Allocator, src: tls_context.TLSConfig) !tls_context.TLSConfig {
    var dst = src;
    dst.server_name = try dupeOptional(allocator, src.server_name);
    errdefer freeOptional(allocator, dst.server_name);
    dst.ca_file = try dupeOptional(allocator, src.ca_file);
    errdefer freeOptional(allocator, dst.ca_file);
    dst.ca_path = try dupeOptional(allocator, src.ca_path);
    errdefer freeOptional(allocator, dst.ca_path);
    dst.cert_file = try dupeOptional(allocator, src.cert_file);
    errdefer freeOptional(allocator, dst.cert_file);
    dst.key_file = try dupeOptional(allocator, src.key_file);
    errdefer freeOptional(allocator, dst.key_file);
    dst.alpn_protocols = try cloneStringSlice(allocator, src.alpn_protocols);
    return dst;
}

fn freeTlsConfig(allocator: std.mem.Allocator, tls: *tls_context.TLSConfig) void {
    freeOptional(allocator, tls.server_name);
    freeOptional(allocator, tls.ca_file);
    freeOptional(allocator, tls.ca_path);
    freeOptional(allocator, tls.cert_file);
    freeOptional(allocator, tls.key_file);
    freeStringSlice(allocator, tls.alpn_protocols);
    tls.* = .{};
}

fn cloneProxyConfig(allocator: std.mem.Allocator, src: socks5.ProxyConfig) !socks5.ProxyConfig {
    var dst = src;
    dst.address = try allocator.dupe(u8, src.address);
    errdefer allocator.free(dst.address);
    dst.username = try dupeOptional(allocator, src.username);
    errdefer freeOptional(allocator, dst.username);
    dst.password = try dupeOptional(allocator, src.password);
    return dst;
}

fn freeProxyConfig(allocator: std.mem.Allocator, proxy: *socks5.ProxyConfig) void {
    allocator.free(proxy.address);
    freeOptional(allocator, proxy.username);
    freeOptional(allocator, proxy.password);
    proxy.* = .{ .address = "", .port = 0 };
}

fn dupeOptional(allocator: std.mem.Allocator, value: ?[]const u8) !?[]const u8 {
    return if (value) |bytes| try allocator.dupe(u8, bytes) else null;
}

fn freeOptional(allocator: std.mem.Allocator, value: ?[]const u8) void {
    if (value) |bytes| allocator.free(bytes);
}

fn cloneStringSlice(allocator: std.mem.Allocator, values: ?[]const []const u8) !?[]const []const u8 {
    const src = values orelse return null;
    const dst = try allocator.alloc([]const u8, src.len);
    errdefer allocator.free(dst);

    var copied: usize = 0;
    errdefer {
        for (dst[0..copied]) |item| allocator.free(item);
    }
    for (src) |item| {
        dst[copied] = try allocator.dupe(u8, item);
        copied += 1;
    }
    return dst;
}

fn freeStringSlice(allocator: std.mem.Allocator, values: ?[]const []const u8) void {
    if (values) |items| {
        for (items) |item| allocator.free(item);
        allocator.free(items);
    }
}
