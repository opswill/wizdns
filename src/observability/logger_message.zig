// observability/logger_message.zig - logger message formatting and sanitization

const std = @import("std");

pub fn formatMessage(
    comptime max_message_bytes: usize,
    buf: []u8,
    comptime fmt: []const u8,
    args: anytype,
) []const u8 {
    var raw_buf: [max_message_bytes]u8 = undefined;

    if (comptime switch (@typeInfo(@TypeOf(args))) {
        .@"struct" => |struct_info| struct_info.field_names.len == 0,
        else => false,
    }) {
        if (comptime std.mem.findAny(u8, fmt, "{}") == null) {
            return sanitizeMessage(buf, fmt);
        }
    }

    var writer = std.Io.Writer.fixed(&raw_buf);
    writer.print(fmt, args) catch {};
    return sanitizeMessage(buf, writer.buffered());
}

pub fn sanitizeMessage(buf: []u8, msg: []const u8) []const u8 {
    const input = std.mem.trim(u8, msg, " \t\r\n");
    var out_len: usize = 0;
    for (input) |ch| {
        if (out_len >= buf.len) break;

        switch (ch) {
            0 => {
                if (out_len + 2 > buf.len) break;
                buf[out_len] = '\\';
                buf[out_len + 1] = '0';
                out_len += 2;
            },
            '\n', '\r' => {
                if (out_len + 2 > buf.len) break;
                buf[out_len] = '\\';
                buf[out_len + 1] = if (ch == '\n') 'n' else 'r';
                out_len += 2;
            },
            '\t' => {
                buf[out_len] = '\t';
                out_len += 1;
            },
            else => {
                if (ch < 0x20 or ch == 0x7f) {
                    if (out_len + 4 > buf.len) break;
                    _ = std.mem.print(buf[out_len .. out_len + 4], "\\x{x:0>2}", .{ch}) catch break;
                    out_len += 4;
                } else {
                    buf[out_len] = ch;
                    out_len += 1;
                }
            },
        }
    }
    return buf[0..out_len];
}
