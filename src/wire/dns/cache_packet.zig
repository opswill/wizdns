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

pub const INLINE_TTL_CAPACITY: usize = 64;

pub const Analysis = struct {
    classification: dns.response_classify.Classification,
    ttl_count: usize,
    lifetime: u32,
    question_patch: QuestionPatch,
    inline_ttls: [INLINE_TTL_CAPACITY]TtlField = undefined,
    inline_ttls_complete: bool = false,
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

pub fn analyze(response: []const u8, requested_type: u16, negative_max_ttl: u32) !Analysis {
    const header = try dns.parseHeader(response);
    if (header.qr == 0 or header.tc != 0 or header.opcode != 0 or header.qdcount != 1) return error.UncacheableResponse;
    if (dns.response_classify.isNeverCacheQtype(requested_type)) return error.UncacheableResponse;

    const question = (try firstQuestionPatch(response)) orelse return error.UncacheableResponse;
    var inline_ttls: [INLINE_TTL_CAPACITY]TtlField = undefined;
    var inline_written: usize = 0;
    const facts = try scan(response, header, requested_type, .{
        .fields = &inline_ttls,
        .written = &inline_written,
        .min_ttl = 0,
        .max_ttl = 0,
        .allow_overflow = true,
    });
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
            facts.soa_lifetime orelse return error.UncacheableResponse,
            negative_max_ttl,
            facts.min_ttl,
        ),
        .referral, .temporary_failure => return error.UncacheableResponse,
    };
    if (lifetime == 0) return error.UncacheableResponse;

    return .{
        .classification = classification,
        .ttl_count = facts.ttl_count,
        .lifetime = lifetime,
        .question_patch = question,
        .inline_ttls = inline_ttls,
        .inline_ttls_complete = facts.ttl_count == inline_written,
    };
}

/// Populates `out` from pre-collected raw TTL fields without rescanning `response`.
pub fn clampTtlFields(raw: []const TtlField, min_ttl: u32, max_ttl: u32, out: []TtlField) void {
    std.debug.assert(raw.len == out.len);
    for (raw, out) |src, *dst| {
        var ttl = src.effective_ttl;
        if (min_ttl != 0) ttl = @max(ttl, min_ttl);
        if (max_ttl != 0) ttl = @min(ttl, max_ttl);
        dst.* = .{ .offset = src.offset, .effective_ttl = ttl };
    }
}

pub fn fillTtlFields(
    response: []const u8,
    min_ttl: u32,
    max_ttl: u32,
    out: []TtlField,
) !void {
    const header = try dns.parseHeader(response);
    var written: usize = 0;
    _ = try scan(response, header, null, .{
        .fields = out,
        .written = &written,
        .min_ttl = min_ttl,
        .max_ttl = max_ttl,
        .allow_overflow = false,
    });
    if (written != out.len) return error.InvalidTtlFieldCount;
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

const Fill = struct {
    fields: []TtlField,
    written: *usize,
    min_ttl: u32,
    max_ttl: u32,
    allow_overflow: bool = false,
};

fn scan(
    response: []const u8,
    header: dns.DnsHeader,
    requested_type: ?u16,
    fill: ?Fill,
) !ScanFacts {
    var facts: ScanFacts = .{};
    var pos = try dns.wire_scan.questionSectionEnd(response, header.qdcount);

    for (0..header.ancount) |_| {
        const rr = try dns.wire_scan.scanResourceRecord(response, &pos);
        if (rr.rtype == TYPE_OPT) return error.UncacheableResponse;
        if (requested_type != null and rr.rtype == requested_type.?) facts.has_requested_answer = true;
        try noteTtl(rr, &facts, fill);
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
        try noteTtl(rr, &facts, fill);
    }
    for (0..header.arcount) |_| {
        const owner_is_root = pos < response.len and response[pos] == 0;
        const rr = try dns.wire_scan.scanResourceRecord(response, &pos);
        if (rr.rtype == TYPE_OPT) {
            if (!owner_is_root or facts.has_opt) return error.UncacheableResponse;
            facts.has_opt = true;
            const ttl = rr.ttl;
            facts.extended_rcode = @intCast(ttl >> 24);
            var options = dns.edns.parser.OptionIterator.init(response[rr.rdata_start..rr.rdata_end]);
            while (try options.next()) |option| {
                if (option.code == .COOKIE) facts.has_cookie = true;
            }
            continue;
        }
        try noteTtl(rr, &facts, fill);
    }
    if (pos != response.len) return error.TrailingPacketData;
    return facts;
}

fn noteTtl(rr: dns.wire_scan.ResourceRecordInfo, facts: *ScanFacts, fill: ?Fill) !void {
    // RFC 2181 treats high-bit TTLs as zero, so the full packet cannot be cached.
    if (rr.ttl > std.math.maxInt(i32)) return error.UncacheableResponse;
    const ttl_offset = std.math.cast(u16, rr.ttl_offset) orelse return error.UncacheableResponse;
    if (rr.rtype == TYPE_TSIG or rr.rtype == TYPE_SIG) {
        facts.authenticated = true;
    }
    facts.ttl_count += 1;
    facts.min_ttl = @min(facts.min_ttl, rr.ttl);
    if (fill) |target| {
        if (target.written.* >= target.fields.len) {
            if (target.allow_overflow) return;
            return error.InvalidTtlFieldCount;
        }
        var ttl = rr.ttl;
        if (target.min_ttl != 0) ttl = @max(ttl, target.min_ttl);
        if (target.max_ttl != 0) ttl = @min(ttl, target.max_ttl);
        target.fields[target.written.*] = .{
            .offset = ttl_offset,
            .effective_ttl = ttl,
        };
        target.written.* += 1;
    }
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
