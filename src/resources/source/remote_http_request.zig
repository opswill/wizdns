// HTTP request builder and redirect URI helpers for remote resource downloads.

const std = @import("std");
const HttpAuthority = @import("../../wire/http_authority.zig");

pub const ResolvedRedirect = struct {
    // URI components borrow text; the caller frees text with its allocator.
    uri: std.Uri,
    text: []u8,
};

pub fn resolveRedirectUri(allocator: std.mem.Allocator, base: std.Uri, location: []const u8) !ResolvedRedirect {
    const base_path_capacity = switch (base.path) {
        .percent_encoded => |path| path.len,
        .raw => |path| try std.math.mul(usize, path.len, 3),
    };
    // resolveInPlace retains Location while writing base path + '/' + new path.
    const merged_capacity = try std.math.add(usize, base_path_capacity, try std.math.add(usize, location.len, 1));
    var buf = try allocator.alloc(u8, try std.math.add(usize, location.len, merged_capacity));
    defer allocator.free(buf);
    @memcpy(buf[0..location.len], location);
    // std.Uri.resolveInPlace requires aux_buf to start at the copied location.
    // Passing the tail slice makes uninitialized bytes part of the URL.
    var aux_buf = buf;
    const resolved = try std.Uri.resolveInPlace(base, location.len, &aux_buf);
    const text = try allocator.print("{f}", .{resolved});
    errdefer allocator.free(text);
    return .{ .uri = try std.Uri.parse(text), .text = text };
}

// Returns an owned request; allocation failures remain OutOfMemory for retry policy.
pub fn buildHttpRequest(
    allocator: std.mem.Allocator,
    uri: std.Uri,
    host_raw: []const u8,
    port: u16,
    extra_headers: []const std.http.Header,
) std.mem.Allocator.Error![]u8 {
    var aw = std.Io.Writer.Allocating.init(allocator);
    defer aw.deinit();
    const w = &aw.writer;

    w.print("GET {f} HTTP/1.1\r\nHost: {f}\r\nConnection: close\r\nAccept-Encoding: identity\r\nUser-Agent: wizdns-resource-fetch/1\r\n", .{
        uri.fmt(.{ .path = true, .query = true }),
        HttpAuthority{ .host = host_raw, .port = port, .default_port = defaultPortForScheme(uri.scheme) orelse 0 },
    }) catch return error.OutOfMemory;
    for (extra_headers) |header| {
        w.print("{s}: {s}\r\n", .{ header.name, header.value }) catch return error.OutOfMemory;
    }
    w.writeAll("\r\n") catch return error.OutOfMemory;
    return try aw.toOwnedSlice();
}

pub fn defaultPortForScheme(scheme: []const u8) ?u16 {
    if (std.ascii.eqlIgnoreCase(scheme, "http")) return 80;
    if (std.ascii.eqlIgnoreCase(scheme, "https")) return 443;
    return null;
}
