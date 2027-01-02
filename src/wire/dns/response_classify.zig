// wire/dns/response_classify.zig - DNS response semantic classification.

const packet_reader = @import("packet_reader.zig");
const wire_scan = @import("wire_scan.zig");
const rcode = @import("rcode.zig");
const rr_types = @import("rr_types.zig");

pub const Classification = enum {
    positive,
    nxdomain,
    nodata,
    referral,
    temporary_failure,
};

pub const Facts = struct {
    effective_rcode: u16,
    has_requested_answer: bool,
    has_authority_soa: bool,
    has_authority_ns: bool,
};

pub fn classify(facts: Facts) Classification {
    if (facts.effective_rcode == rcode.NXDOMAIN) return .nxdomain;
    if (facts.effective_rcode != rcode.NOERROR) return .temporary_failure;
    if (facts.has_requested_answer) return .positive;
    if (facts.has_authority_soa) return .nodata;
    if (facts.has_authority_ns) return .referral;
    return .temporary_failure;
}

pub fn answersQuestion(qtype: u16, rtype: u16) bool {
    return qtype == rtype or qtype == rr_types.QueryType.ANY.toU16();
}

pub fn classifyWithSoa(effective_rcode: u16, has_requested_answer: bool) Classification {
    return classify(.{
        .effective_rcode = effective_rcode,
        .has_requested_answer = has_requested_answer,
        .has_authority_soa = true,
        .has_authority_ns = false,
    });
}

pub fn isNoDataPacket(packet: []const u8, extended_rcode: u8) bool {
    const header = packet_reader.parseHeader(packet) catch return false;
    if (extended_rcode != 0 or header.rcode != rcode.NOERROR or header.qdcount != 1 or header.nscount == 0) return false;
    var pos: usize = 12;
    const question = wire_scan.scanQuestion(packet, &pos) catch return false;
    for (0..header.ancount) |_| {
        const rr = wire_scan.scanResourceRecord(packet, &pos) catch return false;
        if (answersQuestion(question.qtype, rr.rtype)) return false;
    }
    for (0..header.nscount) |_| {
        const rr = wire_scan.scanResourceRecord(packet, &pos) catch return false;
        if (rr.rtype == rr_types.QueryType.SOA.toU16()) return true;
    }
    return false;
}

pub fn isNeverCacheQtype(qtype: u16) bool {
    return qtype == rr_types.QueryType.AXFR.toU16() or
        qtype == rr_types.QueryType.IXFR.toU16() or
        qtype == rr_types.QueryType.ANY.toU16();
}
