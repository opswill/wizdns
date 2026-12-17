// wire/dns_transport.zig - DNS transport protocol tokens.

const std = @import("std");

pub const Protocol = enum {
    udp,
    tcp,
    dot,
    doh,
    doh1,
    doh2,
    doh3,
    doq,

    pub fn fromString(value: []const u8) ?Protocol {
        return std.meta.stringToEnum(Protocol, value);
    }

    pub fn fromConfigString(value: []const u8) ?Protocol {
        const protocol = fromString(value) orelse return null;
        return switch (protocol) {
            .udp, .tcp, .dot, .doh, .doq => protocol,
            .doh1, .doh2, .doh3 => null,
        };
    }

    pub fn toString(self: Protocol) []const u8 {
        return @tagName(self);
    }

    pub fn requiresTLS(self: Protocol) bool {
        return switch (self) {
            .udp, .tcp => false,
            .dot, .doh, .doh1, .doh2, .doh3, .doq => true,
        };
    }
};
