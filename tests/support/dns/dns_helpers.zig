// Builds DNS query packets using the production wire encoder.

const std = @import("std");
const dns = @import("wizdns").wire.dns;

pub fn buildDnsQuery(allocator: std.mem.Allocator, id: u16, qname: []const u8, qtype: u16) ![]u8 {
    const packet = try dns.address_query.buildQueryPacket(allocator, qname, qtype);
    dns.transaction_id.writeAssumeCapacity(packet, id);
    return packet;
}
