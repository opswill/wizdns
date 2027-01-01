// wire/dns/packet_builder.zig - DNS packet builder and targeted wire-level modifiers.
const std = @import("std");
const dns_name = @import("name.zig");
const framing = @import("framing.zig");
const packet_parser = @import("packet_reader.zig");
const wire_scan = @import("wire_scan.zig");
const edns = @import("edns/mod.zig");
const ip_literal = @import("ip_literal.zig");

pub const DnsPacketBuilder = struct {
    allocator: std.mem.Allocator,
    sections: std.ArrayList(u8),

    id: u16 = 0,
    qr: u1 = 0,
    opcode: u4 = 0,
    aa: u1 = 0,
    tc: u1 = 0,
    rd: u1 = 1,
    ra: u1 = 0,
    z: u1 = 0,
    ad: u1 = 0,
    cd: u1 = 0,
    rcode: u4 = 0,

    qdcount: u16 = 0,
    ancount: u16 = 0,
    nscount: u16 = 0,
    arcount: u16 = 0,

    pub fn init(allocator: std.mem.Allocator) DnsPacketBuilder {
        return .{
            .allocator = allocator,
            .sections = std.ArrayList(u8).empty,
        };
    }

    pub fn deinit(self: *DnsPacketBuilder) void {
        self.sections.deinit(self.allocator);
    }

    fn appendInt(list: *std.ArrayList(u8), allocator: std.mem.Allocator, comptime T: type, value: T) !void {
        var buf: [@sizeOf(T)]u8 = undefined;
        std.mem.writeInt(T, buf[0..], value, .big);
        try list.appendSlice(allocator, buf[0..]);
    }

    pub fn copyHeaderFrom(self: *DnsPacketBuilder, dns_packet: []const u8) !void {
        self.copyHeader(try packet_parser.parseHeader(dns_packet));
    }

    fn copyHeader(self: *DnsPacketBuilder, header: @import("packet_types.zig").DnsHeader) void {
        self.id = header.id;
        self.qr = header.qr;
        self.opcode = header.opcode;
        self.aa = header.aa;
        self.tc = header.tc;
        self.rd = header.rd;
        self.ra = header.ra;
        self.z = header.z;
        self.ad = header.ad;
        self.cd = header.cd;
        self.rcode = header.rcode;
    }

    pub fn copyQuestionSection(self: *DnsPacketBuilder, dns_packet: []const u8) !usize {
        const header = try packet_parser.parseHeader(dns_packet);
        const end = try wire_scan.questionSectionEnd(dns_packet, header.qdcount);
        try self.sections.appendSlice(self.allocator, dns_packet[framing.HEADER_BYTES..end]);
        self.qdcount = header.qdcount;
        return end;
    }

    pub fn addEdnsOpt(self: *DnsPacketBuilder, edns_opt: *const edns.EdnsOpt) !void {
        // TYPE: 41 (OPT)
        // CLASS: UDP payload size
        // TTL: Extended RCODE + Version + Flags

        if (self.arcount == std.math.maxInt(u16)) return error.TooManyResourceRecords;

        var options_len: usize = 0;
        for (edns_opt.options) |option| {
            if (option.data.len > std.math.maxInt(u16)) return error.PayloadTooLarge;
            options_len = std.math.add(usize, options_len, 4 + option.data.len) catch return error.PayloadTooLarge;
            if (options_len > std.math.maxInt(u16)) return error.PayloadTooLarge;
        }

        const opt_record_len = 11 + options_len;
        const max_sections_len = framing.MAX_PAYLOAD_BYTES - framing.HEADER_BYTES;
        if (self.sections.items.len > max_sections_len or opt_record_len > max_sections_len - self.sections.items.len) {
            return error.PayloadTooLarge;
        }
        try self.sections.ensureUnusedCapacity(self.allocator, opt_record_len);

        try self.sections.append(self.allocator, 0x00);

        // TYPE (OPT = 41)
        try appendInt(&self.sections, self.allocator, u16, 41);

        // CLASS (UDP payload size)
        try appendInt(&self.sections, self.allocator, u16, edns_opt.udp_size);

        // TTL (Extended RCODE + Version + Flags)
        var ttl: u32 = 0;
        ttl |= @as(u32, edns_opt.extended_rcode) << 24;
        ttl |= @as(u32, edns_opt.version) << 16;
        ttl |= @as(u32, @intFromBool(edns_opt.dnssec_ok)) << 15;
        ttl |= @as(u32, edns_opt.z);
        try appendInt(&self.sections, self.allocator, u32, ttl);

        // RDLENGTH
        try appendInt(&self.sections, self.allocator, u16, @intCast(options_len));

        // RDATA
        for (edns_opt.options) |option| {
            try appendInt(&self.sections, self.allocator, u16, option.code.toU16());
            try appendInt(&self.sections, self.allocator, u16, @intCast(option.data.len));
            try self.sections.appendSlice(self.allocator, option.data);
        }

        self.arcount += 1;
    }

    pub fn build(self: *DnsPacketBuilder) ![]u8 {
        if (self.sections.items.len > framing.MAX_PAYLOAD_BYTES - framing.HEADER_BYTES) return error.PayloadTooLarge;
        var result = try self.allocator.alloc(u8, framing.HEADER_BYTES + self.sections.items.len);

        std.mem.writeInt(u16, result[0..2], self.id, .big);

        // Flags
        var flags: u16 = 0;
        flags |= @as(u16, self.qr) << 15;
        flags |= @as(u16, self.opcode) << 11;
        flags |= @as(u16, self.aa) << 10;
        flags |= @as(u16, self.tc) << 9;
        flags |= @as(u16, self.rd) << 8;
        flags |= @as(u16, self.ra) << 7;
        flags |= @as(u16, self.z) << 6;
        flags |= @as(u16, self.ad) << 5;
        flags |= @as(u16, self.cd) << 4;
        flags |= @as(u16, self.rcode);
        std.mem.writeInt(u16, result[2..4], flags, .big);

        std.mem.writeInt(u16, result[4..6], self.qdcount, .big);
        std.mem.writeInt(u16, result[6..8], self.ancount, .big);
        std.mem.writeInt(u16, result[8..10], self.nscount, .big);
        std.mem.writeInt(u16, result[10..12], self.arcount, .big);

        // Sections
        @memcpy(result[framing.HEADER_BYTES..], self.sections.items);

        return result;
    }
};

/// Modifies or removes the EDNS OPT record while preserving valid wire compression pointers.
pub fn modifyEdns(
    original_packet: []const u8,
    edns_opt_new: ?*const edns.EdnsOpt,
    allocator: std.mem.Allocator,
) ![]u8 {
    var builder = DnsPacketBuilder.init(allocator);
    defer builder.deinit();

    const header = try packet_parser.parseHeader(original_packet);
    builder.copyHeader(header);

    // These sections keep their offsets. OPT is only valid in Additional.
    var pos = try wire_scan.questionSectionEnd(original_packet, header.qdcount);
    for (0..@as(usize, header.ancount) + header.nscount) |_| {
        const rr = try wire_scan.scanResourceRecord(original_packet, &pos);
        if (rr.rtype == 41) return error.InvalidEdnsOptSection;
    }
    try builder.sections.appendSlice(allocator, original_packet[framing.HEADER_BYTES..pos]);
    builder.qdcount = header.qdcount;
    builder.ancount = header.ancount;
    builder.nscount = header.nscount;

    // Process Additional Section: drop existing OPT records. Any non-OPT RR that follows a
    // skipped OPT has shifted wire offsets, so re-encode its owner name and compressed RDATA
    // domain names uncompressed to avoid dangling compression pointers.
    var skipped_opt = false;
    for (0..header.arcount) |_| {
        const rr = try wire_scan.scanResourceRecord(original_packet, &pos);
        if (rr.rtype == 41) {
            skipped_opt = true;
            continue;
        }
        if (!skipped_opt) {
            try builder.sections.appendSlice(builder.allocator, original_packet[rr.start..rr.end]);
        } else {
            try appendDecompressedRecord(&builder.sections, builder.allocator, original_packet, rr);
        }
        builder.arcount += 1;
    }
    if (pos != original_packet.len) return error.TrailingPacketData;

    if (edns_opt_new) |opt| {
        try builder.addEdnsOpt(opt);
    }

    return try builder.build();
}

fn appendDecompressedName(
    out: *std.ArrayList(u8),
    allocator: std.mem.Allocator,
    dns_packet: []const u8,
    pos: *usize,
) !void {
    var name_buf: [dns_name.MAX_WIRE_BYTES]u8 = undefined;
    const name = try wire_scan.uncompressedNameInto(dns_packet, pos, &name_buf);
    try out.appendSlice(allocator, name);
}

fn appendDecompressedRecord(
    out: *std.ArrayList(u8),
    allocator: std.mem.Allocator,
    dns_packet: []const u8,
    rr: wire_scan.ResourceRecordInfo,
) !void {
    var owner_pos = rr.start;
    try appendDecompressedName(out, allocator, dns_packet, &owner_pos);

    try DnsPacketBuilder.appendInt(out, allocator, u16, rr.rtype);
    try DnsPacketBuilder.appendInt(out, allocator, u16, rr.class);
    try DnsPacketBuilder.appendInt(out, allocator, u32, rr.ttl);

    const rdlength_idx = out.items.len;
    try DnsPacketBuilder.appendInt(out, allocator, u16, 0);
    const rdata_out_start = out.items.len;

    var rpos = rr.rdata_start;
    switch (rr.rtype) {
        // RFC 1035 / 2672 single-domain RDATA types that may contain compression pointers.
        2, 3, 4, 5, 7, 8, 9, 12, 39 => {
            try appendDecompressedName(out, allocator, dns_packet, &rpos);
            if (rpos != rr.rdata_end) return error.InvalidRdataLength;
        },
        // SOA: MNAME, RNAME, 20-byte timers.
        6 => {
            try appendDecompressedName(out, allocator, dns_packet, &rpos);
            try appendDecompressedName(out, allocator, dns_packet, &rpos);
            if (rpos > rr.rdata_end or rr.rdata_end - rpos != 20) return error.InvalidRdataLength;
            try out.appendSlice(allocator, dns_packet[rpos..rr.rdata_end]);
        },
        // MINFO / RP: two domain names.
        14, 17 => {
            try appendDecompressedName(out, allocator, dns_packet, &rpos);
            try appendDecompressedName(out, allocator, dns_packet, &rpos);
            if (rpos != rr.rdata_end) return error.InvalidRdataLength;
        },
        // MX / AFSDB / RT: 2-byte prefix + domain name.
        15, 18, 21 => {
            if (rr.rdata_end - rpos < 3) return error.InvalidRdataLength;
            try out.appendSlice(allocator, dns_packet[rpos .. rpos + 2]);
            rpos += 2;
            try appendDecompressedName(out, allocator, dns_packet, &rpos);
            if (rpos != rr.rdata_end) return error.InvalidRdataLength;
        },
        // PX: 2-byte preference + two domain names.
        26 => {
            if (rr.rdata_end - rpos < 4) return error.InvalidRdataLength;
            try out.appendSlice(allocator, dns_packet[rpos .. rpos + 2]);
            rpos += 2;
            try appendDecompressedName(out, allocator, dns_packet, &rpos);
            try appendDecompressedName(out, allocator, dns_packet, &rpos);
            if (rpos != rr.rdata_end) return error.InvalidRdataLength;
        },
        // SRV: 6-byte header + target domain name.
        33 => {
            if (rr.rdata_end - rpos < 7) return error.InvalidRdataLength;
            try out.appendSlice(allocator, dns_packet[rpos .. rpos + 6]);
            rpos += 6;
            try appendDecompressedName(out, allocator, dns_packet, &rpos);
            if (rpos != rr.rdata_end) return error.InvalidRdataLength;
        },
        else => try out.appendSlice(allocator, dns_packet[rr.rdata_start..rr.rdata_end]),
    }

    const rdata_out_len = out.items.len - rdata_out_start;
    if (rdata_out_len > std.math.maxInt(u16)) return error.PayloadTooLarge;
    std.mem.writeInt(u16, out.items[rdlength_idx..][0..2], @intCast(rdata_out_len), .big);
}

/// Rewrite address records in the answer section.
pub fn modifyRdata(
    original_packet: []const u8,
    rr_type: ?u16,
    match_addrs: ?[]const []const u8,
    new_addrs: ?[]const []const u8,
    new_ttl: ?u32, // Null preserves the original TTL.
    allocator: std.mem.Allocator,
) ![]u8 {
    if (new_ttl) |ttl| {
        if (ttl > @import("response_record.zig").MAX_TTL) return error.InvalidTTL;
    }
    var new_ip4: ?[4]u8 = null;
    var new_ip6: ?[16]u8 = null;
    if (new_addrs) |addrs| {
        for (addrs) |addr| switch (try ip_literal.parse(addr)) {
            .ip4 => |bytes| {
                if (new_ip4 != null) return error.DuplicateRdataAddressFamily;
                new_ip4 = bytes;
            },
            .ip6 => |bytes| {
                if (new_ip6 != null) return error.DuplicateRdataAddressFamily;
                new_ip6 = bytes;
            },
        };
    }

    const header = try packet_parser.parseHeader(original_packet);
    var result = try allocator.dupe(u8, original_packet);
    errdefer allocator.free(result);
    var pos = try wire_scan.questionSectionEnd(original_packet, header.qdcount);

    for (0..header.ancount) |_| {
        const rr = try wire_scan.scanResourceRecord(original_packet, &pos);
        const rdata = original_packet[rr.rdata_start..rr.rdata_end];
        if ((rr.rtype == 1 and rdata.len != 4) or (rr.rtype == 28 and rdata.len != 16)) {
            return error.InvalidRdataLength;
        }

        // Determine whether this RR should be modified. When replacement addresses are provided,
        // only modify records whose address family has a configured replacement so a single-family
        // rewrite (e.g. IPv4-only addr + ttl) never mutates the other family's TTL.
        var should_modify = false;
        const family_eligible = if (new_addrs != null)
            (rr.rtype == 1 and new_ip4 != null) or (rr.rtype == 28 and new_ip6 != null)
        else
            (rr.rtype == 1 or rr.rtype == 28);

        if ((rr_type == null or rr_type.? == rr.rtype) and family_eligible) {
            if (match_addrs) |addrs| {
                should_modify = matchIpAddress(rr.rtype, rdata, addrs);
            } else {
                should_modify = true;
            }
        }

        if (should_modify) {
            if (new_ttl) |ttl| std.mem.writeInt(u32, result[rr.ttl_offset..][0..4], ttl, .big);
            if (rr.rtype == 1) {
                if (new_ip4) |addr| @memcpy(result[rr.rdata_start..rr.rdata_end], &addr);
            } else if (new_ip6) |addr| {
                @memcpy(result[rr.rdata_start..rr.rdata_end], &addr);
            }
        }
    }

    for (0..header.nscount) |_| {
        try wire_scan.skipResourceRecord(original_packet, &pos);
    }
    for (0..header.arcount) |_| {
        try wire_scan.skipResourceRecord(original_packet, &pos);
    }
    if (pos != original_packet.len) return error.TrailingPacketData;

    return result;
}

fn matchIpAddress(rtype: u16, rdata: []const u8, match_addrs: []const []const u8) bool {
    for (match_addrs) |addr_str| {
        if (rtype == 1 and rdata.len == 4) {
            // IPv4
            const expected = ip_literal.parseIpv4(addr_str) catch continue;
            if (std.mem.eql(u8, rdata, &expected)) return true;
        } else if (rtype == 28 and rdata.len == 16) {
            // IPv6
            const expected = ip_literal.parseIpv6(addr_str) catch continue;
            if (std.mem.eql(u8, rdata, &expected)) return true;
        }
    }
    return false;
}
