// wire/dns/rcode.zig - DNS response code vocabulary.

const std = @import("std");

pub const ResponseCode = enum(u8) {
    NOERROR = 0,
    FORMERR = 1,
    SERVFAIL = 2,
    NXDOMAIN = 3,
    NOTIMP = 4,
    REFUSED = 5,
    YXDOMAIN = 6,
    YXRRSET = 7,
    NXRRSET = 8,
    NOTAUTH = 9,
    NOTZONE = 10,
    DSOTYPENI = 11,
    _,

    pub fn fromU8(value: u8) ?ResponseCode {
        if (value > 15) return null;
        return @fromBackingInt(@intCast(value));
    }

    pub fn toU8(self: ResponseCode) u8 {
        return @backingInt(self);
    }

    pub fn fromString(value: []const u8) ?ResponseCode {
        const trimmed = std.mem.trim(u8, value, " \t\r\n");
        const map = std.StaticStringMap(ResponseCode).initComptime(.{
            .{ "NOERROR", .NOERROR },
            .{ "FORMERR", .FORMERR },
            .{ "SERVFAIL", .SERVFAIL },
            .{ "NXDOMAIN", .NXDOMAIN },
            .{ "NOTIMP", .NOTIMP },
            .{ "REFUSED", .REFUSED },
            .{ "YXDOMAIN", .YXDOMAIN },
            .{ "YXRRSET", .YXRRSET },
            .{ "NXRRSET", .NXRRSET },
            .{ "NOTAUTH", .NOTAUTH },
            .{ "NOTZONE", .NOTZONE },
            .{ "DSOTYPENI", .DSOTYPENI },
        });

        var upper_buf: [32]u8 = undefined;
        if (trimmed.len > upper_buf.len) return null;
        _ = std.ascii.upperString(upper_buf[0..trimmed.len], trimmed);
        return map.get(upper_buf[0..trimmed.len]);
    }

    pub fn toString(self: ResponseCode) []const u8 {
        return switch (self) {
            .NOERROR => "NOERROR",
            .FORMERR => "FORMERR",
            .SERVFAIL => "SERVFAIL",
            .NXDOMAIN => "NXDOMAIN",
            .NOTIMP => "NOTIMP",
            .REFUSED => "REFUSED",
            .YXDOMAIN => "YXDOMAIN",
            .YXRRSET => "YXRRSET",
            .NXRRSET => "NXRRSET",
            .NOTAUTH => "NOTAUTH",
            .NOTZONE => "NOTZONE",
            .DSOTYPENI => "DSOTYPENI",
            _ => "UNKNOWN",
        };
    }
};

fn parseStrictDecimalU8(digits: []const u8) ?u8 {
    if (digits.len == 0) return null;
    for (digits) |ch| if (!std.ascii.isDigit(ch)) return null;
    return std.fmt.parseInt(u8, digits, 10) catch null;
}

/// Parse a DNS header RCODE name or its 0..15 presentation value.
pub fn parseBaseCode(value: []const u8) ?u8 {
    const trimmed = std.mem.trim(u8, value, " \t\r\n");
    if (parseStrictDecimalU8(trimmed)) |numeric| {
        return if (numeric <= 15) numeric else null;
    }

    if (ResponseCode.fromString(trimmed)) |code| return code.toU8();

    const digits = if (std.ascii.startsWithIgnoreCase(trimmed, "RESERVED"))
        trimmed[8..]
    else if (std.ascii.startsWithIgnoreCase(trimmed, "RCODE"))
        trimmed[5..]
    else
        return null;
    const numeric = parseStrictDecimalU8(digits) orelse return null;
    return if (numeric <= 15) numeric else null;
}

pub const NOERROR = ResponseCode.NOERROR.toU8();
pub const FORMERR = ResponseCode.FORMERR.toU8();
pub const SERVFAIL = ResponseCode.SERVFAIL.toU8();
pub const NXDOMAIN = ResponseCode.NXDOMAIN.toU8();
pub const NOTIMP = ResponseCode.NOTIMP.toU8();
pub const REFUSED = ResponseCode.REFUSED.toU8();
