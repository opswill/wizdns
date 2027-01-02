// Analyzes cached DNS packets and patches per-record TTL fields on lookup.

const std = @import("std");
const dns = @import("mod.zig");
const dns_name = @import("name.zig");

const TYPE_SOA: u16 = 6;
const TYPE_NS: u16 = 2;
const TYPE_SIG: u16 = 24;
const TYPE_OPT: u16 = 41;
const TYPE_TSIG: u16 = 250;

pub const TtlField = struct {
    offset: u16,
    effective_ttl: u32,
};

pub const QuestionPatch = struct {
    offset: u16,
    len: u16,
};

// A root owner plus the fixed RR header consumes at least eleven bytes.
pub const TtlOffsets = [dns.framing.MAX_PAYLOAD_BYTES / 11]u16;

pub const Analysis = struct {
    classification: dns.response_classify.Classification,
    ttl_offsets: []const u16,
    lifetime: u32,
    question_patch: QuestionPatch,

    pub fn fillTtls(self: Analysis, packet: []const u8, min_ttl: u32, max_ttl: u32, out: []TtlField) void {
        for (self.ttl_offsets, out) |offset, *dst| {
            var ttl = std.mem.readInt(u32, packet[offset..][0..4], .big);
            if (min_ttl != 0) ttl = @max(ttl, min_ttl);
            if (max_ttl != 0) ttl = @min(ttl, max_ttl);
            dst.* = .{ .offset = offset, .effective_ttl = ttl };
        }
    }
};

const ScanFacts = struct {
    ttl_count: usize = 0,
    min_ttl: u32 = std.math.maxInt(u32),
    soa_lifetime: ?u32 = null,
    has_requested_answer: bool = false,
    has_authority_soa: bool = false,
    has_authority_ns: bool = false,
    has_opt: bool = false,
    extended_rcode: u8 = 0,
    authenticated: bool = false,
    has_cookie: bool = false,
};

/// Layout is only valid for the unchanged upstream body. The result borrows offsets.
pub fn analyze(response: []const u8, requested_type: u16, negative_max_ttl: u32, layout: ?dns.response_validation.Layout, offsets: *TtlOffsets) !Analysis {
    if (response.len > dns.framing.MAX_PAYLOAD_BYTES) return error.UncacheableResponse;
    const header = try dns.parseHeader(response);
    if (header.qr == 0 or header.tc != 0 or header.opcode != 0 or header.qdcount != 1) return error.UncacheableResponse;
    if (dns.response_classify.isNeverCacheQtype(requested_type)) return error.UncacheableResponse;

    const question = (try firstQuestionPatch(response)) orelse return error.UncacheableResponse;
    const answer_start = @as(usize, question.offset) + question.len + 4;
    if (layout) |validated| {
        if (validated.offsets[0] != answer_start or validated.opt.presence.cookie) return error.UncacheableResponse;
    }
    const facts = try scan(response, header, requested_type, answer_start, layout, offsets);
    if (facts.authenticated or facts.has_cookie) return error.UncacheableResponse;

    const effective_rcode = (@as(u16, facts.extended_rcode) << 4) | header.rcode;
    const classification = dns.response_classify.classify(.{
        .effective_rcode = effective_rcode,
        .has_requested_answer = facts.has_requested_answer,
        .has_authority_soa = facts.has_authority_soa,
        .has_authority_ns = facts.has_authority_ns,
    });

    const lifetime = switch (classification) {
        .positive => if (facts.min_ttl == std.math.maxInt(u32)) return error.UncacheableResponse else facts.min_ttl,
        .nxdomain, .nodata => @min(
            facts.soa_lifetime orelse return error.MissingNegativeSoa,
            negative_max_ttl,
            facts.min_ttl,
        ),
        .referral, .temporary_failure => return error.UncacheableResponse,
    };
    if (lifetime == 0) return error.ZeroLifetime;

    return .{
        .classification = classification,
        .ttl_offsets = offsets[0..facts.ttl_count],
        .lifetime = lifetime,
        .question_patch = question,
    };
}

pub fn patchTtls(packet: []u8, fields: []const TtlField, age_seconds: u64, stale_ttl: ?u32) void {
    for (fields) |field| {
        const remaining: u32 = stale_ttl orelse if (age_seconds >= field.effective_ttl)
            0
        else
            field.effective_ttl - @as(u32, @intCast(age_seconds));
        std.mem.writeInt(u32, packet[field.offset..][0..4], remaining, .big);
    }
}

pub fn questionCanPatch(request: []const u8, response: []const u8, expected: QuestionPatch) bool {
    const start: usize = expected.offset;
    const end = start + expected.len;
    // Length octets are below ASCII 'A'. QTYPE and QCLASS must match byte for byte.
    return request.len >= end + 4 and std.ascii.eqlIgnoreCase(request[start..end], response[start..end]) and
        std.mem.eql(u8, request[end..][0..4], response[end..][0..4]);
}

fn firstQuestionPatch(packet: []const u8) !?QuestionPatch {
    var pos: usize = dns.framing.HEADER_BYTES;
    const start = pos;
    while (pos < packet.len) {
        const len = packet[pos];
        if ((len & 0xc0) != 0) return null;
        pos += 1;
        if (len == 0) break;
        if (len > dns_name.MAX_LABEL_BYTES or pos + len > packet.len) return error.InvalidQuestion;
        pos += len;
    }
    if (pos + 4 > packet.len or pos - start > dns_name.MAX_WIRE_BYTES) return error.InvalidQuestion;
    const offset = std.math.cast(u16, start) orelse return error.InvalidQuestion;
    const len = std.math.cast(u16, pos - start) orelse return error.InvalidQuestion;
    return .{ .offset = offset, .len = len };
}

fn scan(
    response: []const u8,
    header: dns.DnsHeader,
    requested_type: u16,
    answer_start: usize,
    layout: ?dns.response_validation.Layout,
    offsets: *TtlOffsets,
) !ScanFacts {
    var facts: ScanFacts = .{};
    var pos = answer_start;

    for (0..header.ancount) |_| {
        const rr = try dns.wire_scan.scanResourceRecord(response, &pos);
        if (rr.rtype == TYPE_OPT) return error.UncacheableResponse;
        if (dns.response_classify.answersQuestion(requested_type, rr.rtype)) facts.has_requested_answer = true;
        try noteTtl(rr, &facts, offsets);
    }
    for (0..header.nscount) |_| {
        const rr = try dns.wire_scan.scanResourceRecord(response, &pos);
        if (rr.rtype == TYPE_OPT) return error.UncacheableResponse;
        if (rr.rtype == TYPE_SOA) {
            facts.has_authority_soa = true;
            const soa_minimum = try soaMinimum(response, rr.rdata_start, rr.rdata_end);
            const soa_ttl = @min(rr.ttl, soa_minimum);
            facts.soa_lifetime = if (facts.soa_lifetime) |prev| @min(prev, soa_ttl) else soa_ttl;
        } else if (rr.rtype == TYPE_NS) {
            facts.has_authority_ns = true;
        }
        try noteTtl(rr, &facts, offsets);
    }
    for (0..header.arcount) |_| {
        const owner_is_root = pos < response.len and response[pos] == 0;
        const rr = try dns.wire_scan.scanResourceRecord(response, &pos);
        if (rr.rtype == TYPE_OPT) {
            if (!owner_is_root or facts.has_opt) return error.UncacheableResponse;
            facts.has_opt = true;
            const ttl = rr.ttl;
            facts.extended_rcode = @intCast(ttl >> 24);
            if (layout) |validated| {
                if (validated.opt.rdata_start != rr.rdata_start) return error.UncacheableResponse;
                continue;
            }
            var options = dns.edns.parser.OptionIterator.init(response[rr.rdata_start..rr.rdata_end]);
            while (try options.next()) |option| {
                if (option.code == .COOKIE) facts.has_cookie = true;
            }
            continue;
        }
        try noteTtl(rr, &facts, offsets);
    }
    if (pos != response.len) return error.TrailingPacketData;
    return facts;
}

fn noteTtl(rr: dns.wire_scan.ResourceRecordInfo, facts: *ScanFacts, offsets: *TtlOffsets) !void {
    // RFC 2181 treats high-bit TTLs as zero, so the full packet cannot be cached.
    if (rr.ttl > dns.response_record.MAX_TTL) return error.UncacheableResponse;
    const ttl_offset = std.math.cast(u16, rr.ttl_offset) orelse return error.UncacheableResponse;
    if (rr.rtype == TYPE_TSIG or rr.rtype == TYPE_SIG) {
        facts.authenticated = true;
    }
    offsets[facts.ttl_count] = ttl_offset;
    facts.ttl_count += 1;
    facts.min_ttl = @min(facts.min_ttl, rr.ttl);
}

fn soaMinimum(packet: []const u8, start: usize, end: usize) !u32 {
    var pos = start;
    for (0..2) |_| {
        dns.wire_scan.skipName(packet, &pos) catch return error.InvalidSoa;
        if (pos > end) return error.InvalidSoa;
    }
    if (end - pos != 20) return error.InvalidSoa;
    return std.mem.readInt(u32, packet[pos + 16 ..][0..4], .big);
}
