// DNS response wire-level validation.

const std = @import("std");
const framing = @import("framing.zig");
const packet_reader = @import("packet_reader.zig");
const wire_scan = @import("wire_scan.zig");
const edns_parser = @import("edns/parser.zig");

pub const QueryExpectation = struct {
    id: u16,
    opcode: u4,
    qdcount: u16,
    question_hash: [2]u64,
};

/// Borrow-free facts from a validated DNS payload, unchanged by TXID restoration.
pub const Layout = struct {
    offsets: [3]u16,
    opt: edns_parser.Summary,
};

pub const Inspection = struct {
    layout: Layout,
    effective_rcode: u16,
};

/// Valid only for this unchanged body and expectation. TXID restoration updates the expectation.
pub const ValidatedResponse = struct {
    packet: []const u8,
    expectation: QueryExpectation,
    effective_rcode: u16,
    layout: Layout,

    pub fn matches(self: ValidatedResponse, body: []const u8, expectation: QueryExpectation) bool {
        return self.packet.ptr == body.ptr and self.packet.len == body.len and std.meta.eql(self.expectation, expectation);
    }
};

pub fn queryExpectation(query_packet: []const u8) !QueryExpectation {
    const header = packet_reader.parseHeader(query_packet) catch return error.InvalidDnsResponse;
    if (header.qr != 0 or header.qdcount == 0) return error.InvalidDnsResponse;
    var pos: usize = framing.HEADER_BYTES;
    const hash = hashQuestions(query_packet, header.qdcount, &pos) catch return error.InvalidDnsResponse;
    return .{
        .id = header.id,
        .opcode = header.opcode,
        .qdcount = header.qdcount,
        .question_hash = hash,
    };
}

pub fn validateResponse(response_packet: []const u8) !void {
    _ = try validateResponseRcode(response_packet);
}

pub fn validateResponseRcode(response_packet: []const u8) !u16 {
    return (try inspect(response_packet, null)).effective_rcode;
}

pub fn validateResponseMatchesQuery(response_packet: []const u8, query_packet: []const u8) !void {
    const expectation = try queryExpectation(query_packet);
    _ = try validateResponseMatchesExpectation(response_packet, expectation);
}

pub fn validateResponseMatchesExpectation(response_packet: []const u8, expectation: QueryExpectation) !u16 {
    return (try inspect(response_packet, expectation)).effective_rcode;
}

pub fn inspect(response_packet: []const u8, expectation_opt: ?QueryExpectation) !Inspection {
    if (response_packet.len > framing.MAX_PAYLOAD_BYTES) return error.InvalidDnsResponse;
    if (response_packet.len < framing.HEADER_BYTES) return error.InvalidDnsResponse;

    const header = packet_reader.parseHeader(response_packet) catch return error.InvalidDnsResponse;
    if (header.qr != 1 or header.z != 0 or header.qdcount == 0) return error.InvalidDnsResponse;

    var pos: usize = framing.HEADER_BYTES;
    if (expectation_opt) |expectation| {
        if (expectation.id != header.id or
            expectation.opcode != header.opcode or
            header.qdcount != expectation.qdcount)
        {
            return error.InvalidDnsResponse;
        }
        const hash = hashQuestions(response_packet, header.qdcount, &pos) catch return error.InvalidDnsResponse;
        if (hash[0] != expectation.question_hash[0] or hash[1] != expectation.question_hash[1]) {
            return error.InvalidDnsResponse;
        }
    } else {
        for (0..header.qdcount) |_| {
            _ = wire_scan.scanQuestion(response_packet, &pos) catch return error.InvalidDnsResponse;
        }
    }

    const answer: u16 = @intCast(pos);
    for (0..header.ancount) |_| {
        const rr = validateResourceRecord(response_packet, &pos) catch return error.InvalidDnsResponse;
        if (rr.rtype == 41) return error.InvalidDnsResponse;
    }
    const authority: u16 = @intCast(pos);
    for (0..header.nscount) |_| {
        const rr = validateResourceRecord(response_packet, &pos) catch return error.InvalidDnsResponse;
        if (rr.rtype == 41) return error.InvalidDnsResponse;
    }
    const additional: u16 = @intCast(pos);
    var opt: edns_parser.Summary = .{};
    for (0..header.arcount) |_| {
        const rr = validateResourceRecord(response_packet, &pos) catch return error.InvalidDnsResponse;
        if (rr.rtype == 41) opt.observe(response_packet, rr) catch return error.InvalidDnsResponse;
    }
    if (pos != response_packet.len) return error.InvalidDnsResponse;
    const extended: u16 = if (opt.view(response_packet)) |v| v.extended_rcode else 0;
    return .{ .effective_rcode = (extended << 4) | header.rcode, .layout = .{ .offsets = .{ answer, authority, additional }, .opt = opt } };
}

fn validateResourceRecord(packet: []const u8, pos: *usize) !wire_scan.ResourceRecordInfo {
    const rr = try wire_scan.scanResourceRecord(packet, pos);
    const rdata_len = rr.rdata_end - rr.rdata_start;
    if ((rr.rtype == 1 and rdata_len != 4) or (rr.rtype == 28 and rdata_len != 16)) {
        return error.InvalidRdataLength;
    }
    switch (rr.rtype) {
        2, 5, 12, 39 => try validateDomainRdata(packet, rr.rdata_start, rr.rdata_end),
        6 => try validateSoaRdata(packet, rr.rdata_start, rr.rdata_end),
        15 => {
            if (rdata_len < 3) return error.InvalidRdataLength;
            try validateDomainRdata(packet, rr.rdata_start + 2, rr.rdata_end);
        },
        16 => try validateTextRdata(packet[rr.rdata_start..rr.rdata_end]),
        33 => {
            if (rdata_len < 7) return error.InvalidRdataLength;
            try validateDomainRdata(packet, rr.rdata_start + 6, rr.rdata_end);
        },
        else => {},
    }
    return rr;
}

fn validateDomainRdata(packet: []const u8, start: usize, end: usize) !void {
    var pos = start;
    try wire_scan.skipName(packet, &pos);
    if (pos != end) return error.InvalidRdataLength;
}

fn validateSoaRdata(packet: []const u8, start: usize, end: usize) !void {
    if (end - start < 22) return error.InvalidRdataLength;

    var pos = start;
    try wire_scan.skipName(packet, &pos);
    if (pos > end) return error.InvalidRdataLength;
    try wire_scan.skipName(packet, &pos);
    if (pos > end or end - pos != 20) return error.InvalidRdataLength;
}

fn validateTextRdata(rdata: []const u8) !void {
    if (rdata.len == 0) return error.InvalidRdataLength;

    var pos: usize = 0;
    while (pos < rdata.len) {
        const len = rdata[pos];
        pos += 1;
        if (len > rdata.len - pos) return error.InvalidRdataLength;
        pos += len;
    }
}

fn hashQuestions(packet: []const u8, qdcount: u16, pos: *usize) ![2]u64 {
    var h1 = std.hash.Wyhash.init(0x9e3779b97f4a7c15);
    var h2 = std.hash.Wyhash.init(0xc2b2ae3d27d4eb4f);
    for (0..qdcount) |_| {
        var name_buf: [255]u8 = undefined;
        const name = try wire_scan.canonicalNameInto(packet, pos, &name_buf);
        if (pos.* + 4 > packet.len) return error.InvalidDnsResponse;
        const name_len: u16 = @intCast(name.len);
        const tail = packet[pos.*..][0..4];
        h1.update(std.mem.asBytes(&name_len));
        h1.update(name);
        h1.update(tail);
        h2.update(std.mem.asBytes(&name_len));
        h2.update(name);
        h2.update(tail);
        pos.* += 4;
    }
    return .{ h1.final(), h2.final() };
}
