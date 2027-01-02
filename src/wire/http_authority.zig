// Formats HTTP authority values for Host and HTTP/2/3 pseudo-headers.

const std = @import("std");

host: []const u8,
port: u16,
default_port: u16,

pub fn uriHost(uri: std.Uri, buffer: []u8) ![]const u8 {
    const component = uri.host orelse return error.UriMissingHost;
    const raw = try component.toRaw(buffer);
    if (raw.len < 2 or raw[0] != '[' or raw[raw.len - 1] != ']') return raw;
    const literal = raw[1 .. raw.len - 1];
    _ = std.Io.net.Ip6Address.parse(literal, 0) catch return error.InvalidHostName;
    return literal;
}

pub fn format(self: @This(), writer: *std.Io.Writer) std.Io.Writer.Error!void {
    const bracket = std.mem.findScalar(u8, self.host, ':') != null and
        !std.mem.startsWith(u8, self.host, "[");
    if (bracket) try writer.writeByte('[');
    try writer.writeAll(self.host);
    if (bracket) try writer.writeByte(']');
    if (self.port != 0 and self.port != self.default_port) try writer.print(":{d}", .{self.port});
}
