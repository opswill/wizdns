// Formats HTTP authority values for Host and HTTP/2/3 pseudo-headers.

const std = @import("std");

host: []const u8,
port: u16,
default_port: u16,

pub fn format(self: @This(), writer: *std.Io.Writer) std.Io.Writer.Error!void {
    const bracket = std.mem.findScalar(u8, self.host, ':') != null and
        !std.mem.startsWith(u8, self.host, "[");
    if (bracket) try writer.writeByte('[');
    try writer.writeAll(self.host);
    if (bracket) try writer.writeByte(']');
    if (self.port != 0 and self.port != self.default_port) try writer.print(":{d}", .{self.port});
}
