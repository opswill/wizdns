// DNS single-question address query packet helpers.

const std = @import("std");
const framing = @import("framing.zig");
const dns_name = @import("name.zig");
const edns_parser = @import("edns/parser.zig");
const packet_reader = @import("packet_reader.zig");
const rr_types = @import("rr_types.zig");
const wire_scan = @import("wire_scan.zig");

pub const AddressAnswer = union(enum) {
    ipv4: [4]u8,
    ipv6: [16]u8,
};

const AddressRecord = union(enum) {
    address: AddressAnswer,
    cname: []const u8,
};

pub fn buildQueryPacket(allocator: std.mem.Allocator, hostname: []const u8, qtype: u16) ![]u8 {
    var out = try std.ArrayList(u8).initCapacity(allocator, framing.HEADER_BYTES + hostname.len + 6);
    errdefer out.deinit(allocator);

    var header = std.mem.zeroes([framing.HEADER_BYTES]u8);
    std.mem.writeInt(u16, header[2..4], 0x0100, .big);
    std.mem.writeInt(u16, header[4..6], 1, .big);
    try out.appendSlice(allocator, &header);

    try dns_name.appendWire(&out, allocator, hostname);

    var tail: [4]u8 = undefined;
    std.mem.writeInt(u16, tail[0..2], qtype, .big);
    std.mem.writeInt(u16, tail[2..4], 1, .big);
    try out.appendSlice(allocator, &tail);

    return try out.toOwnedSlice(allocator);
}

pub fn firstAddressAnswer(allocator: std.mem.Allocator, response: []const u8) !?AddressAnswer {
    const header = try packet_reader.parseHeader(response);
    if (header.qr != 1 or header.rcode != @import("rcode.zig").NOERROR or header.qdcount != 1) return null;
    if (try edns_parser.extendedRcodeFromPacket(response) != 0) return null;

    var pos: usize = framing.HEADER_BYTES;
    var name_buf: [dns_name.MAX_WIRE_BYTES]u8 = undefined;
    const question_name = try wire_scan.canonicalNameInto(response, &pos, &name_buf);
    if (pos + 4 > response.len) return error.PacketTooShort;
    const qtype = std.mem.readInt(u16, response[pos..][0..2], .big);
    const qclass = std.mem.readInt(u16, response[pos + 2 ..][0..2], .big);
    pos += 4;
    if (qclass != rr_types.CLASS_IN or (qtype != 1 and qtype != 28)) return null;

    var arena_state = std.heap.ArenaAllocator.init(allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    var records = std.StringHashMap(AddressRecord).init(arena);
    const normalized_question = try arena.dupe(u8, question_name);

    for (0..header.ancount) |_| {
        const start = pos;
        const owner = try wire_scan.canonicalNameInto(response, &pos, &name_buf);
        const rr = try wire_scan.scanRecordAfterName(response, start, &pos);
        if (rr.class != rr_types.CLASS_IN or (rr.rtype != qtype and rr.rtype != @backingInt(rr_types.QueryType.CNAME))) continue;

        const normalized_owner = try arena.dupe(u8, owner);
        const entry = try records.getOrPut(normalized_owner);
        if (entry.found_existing) continue;

        const rdata = response[rr.rdata_start..rr.rdata_end];
        if (rr.rtype == 1 and rdata.len == 4) {
            entry.value_ptr.* = .{ .address = .{ .ipv4 = rdata[0..4].* } };
        } else if (rr.rtype == 28 and rdata.len == 16) {
            entry.value_ptr.* = .{ .address = .{ .ipv6 = rdata[0..16].* } };
        } else if (rr.rtype == @backingInt(rr_types.QueryType.CNAME)) {
            var target_pos = rr.rdata_start;
            const target = try wire_scan.canonicalNameInto(response, &target_pos, &name_buf);
            if (target_pos != rr.rdata_end) return error.InvalidRdataLength;
            entry.value_ptr.* = .{ .cname = try arena.dupe(u8, target) };
        } else {
            return error.InvalidRdataLength;
        }
    }

    var current: []const u8 = normalized_question;
    var remaining = records.count() + 1;
    while (remaining > 0) : (remaining -= 1) {
        const record = records.get(current) orelse return null;
        switch (record) {
            .address => |address| return address,
            .cname => |target| current = target,
        }
    }
    return error.CnameLoop;
}
