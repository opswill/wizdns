// Encodes an effective query and logical route into a bounded thread-local key.

const std = @import("std");
const cache = @import("../cache/mod.zig");
const dns = @import("../wire/dns/mod.zig");

pub const TransportProfile = dns.query_variant.TransportProfile;

threadlocal var variant_scratch: [4096]u8 = undefined;
threadlocal var key_scratch: [8192]u8 = undefined;
threadlocal var lower_wire: [dns.name.MAX_WIRE_BYTES]u8 = undefined;

/// Only offsets and scalars cross the asynchronous boundary with the owned packet.
pub const Context = struct {
    opt: dns.edns.parser.Summary,
    qclass: u16,
    arcount: u16,
    wire_len: u8,
    fold_case: bool,
    transport: TransportProfile,

    /// The returned bytes expire at the next encoding on this thread.
    pub fn encode(self: Context, packet: []const u8, qtype: u16, listener: ?[]const u8, upstream: []const u8, rule_index: ?usize) ![]const u8 {
        if (self.wire_len == 0 or dns.response_classify.isNeverCacheQtype(qtype)) return error.UncacheableQuery;
        const wire_name = packet[dns.framing.HEADER_BYTES..][0..self.wire_len];
        const rule_id: u32 = if (rule_index) |idx| blk: {
            if (idx >= std.math.maxInt(u32)) return error.RuleIndexOverflow;
            break :blk @intCast(idx + 1);
        } else 0;
        return cache.key.encode(.{
            .qname = if (self.fold_case) std.ascii.lowerString(&lower_wire, wire_name) else wire_name,
            .qtype = qtype,
            .qclass = self.qclass,
            .listener = listener orelse "",
            .upstream = upstream,
            .matched_rule_id = rule_id,
            .variant = try dns.query_variant.encodeParsed(packet, self.arcount, self.opt, self.transport, &variant_scratch),
        }, &key_scratch);
    }
};
