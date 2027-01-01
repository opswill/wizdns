// DNS response construction and UDP truncation.

const std = @import("std");
const packet_parser = @import("packet_reader.zig");
const response_records = @import("response_records.zig");
const wire_scan = @import("wire_scan.zig");
const record_model = @import("response_record.zig");
const ip_literal = @import("ip_literal.zig");
const rr_types = @import("rr_types.zig");
const framing = @import("framing.zig");

const calculateRdataLength = response_records.calculateRdataLength;
const dns_name = @import("name.zig");
const writeSection = response_records.writeSection;

fn ensureRecordCountFits(count: usize) !u16 {
    return std.math.cast(u16, count) orelse error.TooManyResourceRecords;
}

fn checkedAdd(a: usize, b: usize) !usize {
    return std.math.add(usize, a, b) catch error.ResponseTooLarge;
}

fn checkedMul(a: usize, b: usize) !usize {
    return std.math.mul(usize, a, b) catch error.ResponseTooLarge;
}

/// The result borrows the original response or the truncation buffer.
pub fn truncateResponseForUdp(response: []const u8, max_len: usize, out: []u8) ![]const u8 {
    if (response.len <= max_len) return response;
    if (response.len < framing.HEADER_BYTES or max_len < framing.HEADER_BYTES) return error.InvalidDnsResponse;

    const header = try packet_parser.parseHeader(response);
    if (header.qr != 1) return error.InvalidDnsResponse;
    const question_end = wire_scan.questionSectionEnd(response, header.qdcount) catch return error.InvalidDnsResponse;
    const truncated_len = if (question_end <= max_len) question_end else framing.HEADER_BYTES;
    if (out.len < truncated_len) return error.InvalidDnsResponse;
    @memcpy(out[0..truncated_len], response[0..truncated_len]);

    var flags = std.mem.readInt(u16, out[2..4], .big);
    flags |= 0x0200;
    std.mem.writeInt(u16, out[2..4], flags, .big);
    if (truncated_len == framing.HEADER_BYTES) @memset(out[4..6], 0);
    @memset(out[6..framing.HEADER_BYTES], 0);
    return out[0..truncated_len];
}

const RecordCounts = struct {
    answer: u16 = 0,
    authority: u16 = 0,
    additional: u16 = 0,
};

fn writeResponsePrefix(response: []u8, request_prefix: []const u8, rcode: u8, options: ReplyFlags, counts: RecordCounts) void {
    @memcpy(response[0..2], request_prefix[0..2]);
    // Only OPCODE and RD are inherited from the request.
    const request_flags = std.mem.readInt(u16, request_prefix[2..4], .big);
    var flags: u16 = 0x8000 | (request_flags & 0x7900) | (rcode & 0x0f);
    flags |= @as(u16, @intFromBool(options.aa)) << 10;
    flags |= @as(u16, @intFromBool(options.ra)) << 7;
    flags |= @as(u16, @intFromBool(options.ad)) << 5;
    flags |= @as(u16, @intFromBool(options.cd)) << 4;
    std.mem.writeInt(u16, response[2..4], flags, .big);

    const qdcount = if (request_prefix.len == framing.HEADER_BYTES) 0 else std.mem.readInt(u16, request_prefix[4..6], .big);
    std.mem.writeInt(u16, response[4..6], qdcount, .big);
    std.mem.writeInt(u16, response[6..8], counts.answer, .big);
    std.mem.writeInt(u16, response[8..10], counts.authority, .big);
    std.mem.writeInt(u16, response[10..12], counts.additional, .big);
    @memcpy(response[framing.HEADER_BYTES..request_prefix.len], request_prefix[framing.HEADER_BYTES..]);
}

pub fn buildRejectResponse(original_packet: []const u8, rcode: u8, allocator: std.mem.Allocator) ![]u8 {
    if (original_packet.len < framing.HEADER_BYTES) return error.PacketTooShort;
    const qdcount = std.mem.readInt(u16, original_packet[4..6], .big);
    const end = wire_scan.questionSectionEnd(original_packet, qdcount) catch return error.MalformedPacket;
    const response = try allocator.alloc(u8, end);
    writeResponsePrefix(response, original_packet[0..end], rcode, .{}, .{});
    return response;
}

pub fn buildHeaderOnlyResponse(original_packet: []const u8, rcode: u8, allocator: std.mem.Allocator) ![]u8 {
    if (original_packet.len < framing.HEADER_BYTES) return error.PacketTooShort;
    const response = try allocator.alloc(u8, framing.HEADER_BYTES);
    writeResponsePrefix(response, original_packet[0..framing.HEADER_BYTES], rcode, .{}, .{});
    return response;
}

/// Builds an RFC 6891 section 6.1.3 BADVERS (extended RCODE 16) response with a version-0 OPT record.
pub fn buildBadVersResponse(original_packet: []const u8, allocator: std.mem.Allocator) ![]u8 {
    if (original_packet.len < framing.HEADER_BYTES) return error.PacketTooShort;

    const qdcount = std.mem.readInt(u16, original_packet[4..6], .big);
    const question_end = wire_scan.questionSectionEnd(original_packet, qdcount) catch framing.HEADER_BYTES;
    const response_len = try checkedAdd(question_end, 11);
    if (response_len > framing.MAX_PAYLOAD_BYTES) return error.ResponseTooLarge;

    const response = try allocator.alloc(u8, response_len);
    writeResponsePrefix(response, original_packet[0..question_end], 0, .{}, .{ .additional = 1 });

    var opt_pos = question_end;
    response[opt_pos] = 0x00;
    opt_pos += 1;
    std.mem.writeInt(u16, response[opt_pos..][0..2], 41, .big);
    opt_pos += 2;
    std.mem.writeInt(u16, response[opt_pos..][0..2], 1232, .big);
    opt_pos += 2;
    // Extended RCODE = 1 (BADVERS = 16), EDNS version = 0, flags = 0.
    std.mem.writeInt(u32, response[opt_pos..][0..4], 0x0100_0000, .big);
    opt_pos += 4;
    std.mem.writeInt(u16, response[opt_pos..][0..2], 0, .big);

    return response;
}

/// Builds a DNS response from hosts IP strings (A/AAAA) with optional reply flags and TTL.
pub fn buildHostsResponseWithOptions(
    original_packet: []const u8,
    ip_strs: []const []const u8,
    qtype: u16,
    flags_opt: ReplyFlags,
    ttl: u32,
    allocator: std.mem.Allocator,
) ![]u8 {
    if (ttl > record_model.MAX_TTL) return error.InvalidTTL;
    if (original_packet.len < framing.HEADER_BYTES) {
        return error.PacketTooShort;
    }

    var pos: usize = framing.HEADER_BYTES;
    const qdcount = std.mem.readInt(u16, original_packet[4..6], .big);

    if (qdcount != 1) {
        return error.InvalidQuestionCount;
    }

    const question = wire_scan.scanQuestion(original_packet, &pos) catch {
        return error.MalformedPacket;
    };
    const qclass = question.qclass;

    if (qtype != 1 and qtype != 28) {
        return error.UnsupportedQueryType;
    }

    const is_ipv4_query = (qtype == rr_types.QueryType.A.toU16());
    const rdata_len: u16 = if (is_ipv4_query) 4 else 16;
    const answer_rr_len = 2 + 2 + 2 + 4 + 2 + rdata_len;
    const ancount = try ensureRecordCountFits(ip_strs.len);

    const answers_len = try checkedMul(answer_rr_len, ip_strs.len);
    const response_len = try checkedAdd(pos, answers_len);
    if (response_len > framing.MAX_PAYLOAD_BYTES) return error.ResponseTooLarge;
    var response = try allocator.alloc(u8, response_len);
    errdefer allocator.free(response);

    writeResponsePrefix(response, original_packet[0..pos], 0, flags_opt, .{ .answer = ancount });

    var ans_pos = pos;
    for (ip_strs) |ip_str| {
        std.mem.writeInt(u16, response[ans_pos..][0..2], framing.QUESTION_NAME_POINTER, .big);
        ans_pos += 2;
        std.mem.writeInt(u16, response[ans_pos..][0..2], qtype, .big);
        ans_pos += 2;
        std.mem.writeInt(u16, response[ans_pos..][0..2], qclass, .big);
        ans_pos += 2;
        std.mem.writeInt(u32, response[ans_pos..][0..4], ttl, .big);
        ans_pos += 4;
        std.mem.writeInt(u16, response[ans_pos..][0..2], rdata_len, .big);
        ans_pos += 2;

        if (is_ipv4_query) {
            response[ans_pos..][0..4].* = try ip_literal.parseIpv4(ip_str);
        } else {
            response[ans_pos..][0..16].* = try ip_literal.parseIpv6(ip_str);
        }
        ans_pos += rdata_len;
    }

    return response;
}

pub fn buildHostsResponse(
    original_packet: []const u8,
    ip_strs: []const []const u8,
    qtype: u16,
    allocator: std.mem.Allocator,
) ![]u8 {
    return buildHostsResponseWithOptions(original_packet, ip_strs, qtype, .{}, 600, allocator);
}

pub const ReplyFlags = struct {
    aa: bool = false,
    ra: bool = false,
    ad: bool = false,
    cd: bool = false,
};

pub fn buildReplyResponse(
    original_packet: []const u8,
    rcode: u8,
    flags_opt: ReplyFlags,
    answer: []const record_model.ResponseRecord,
    authority: []const record_model.ResponseRecord,
    additional: []const record_model.ResponseRecord,
    allocator: std.mem.Allocator,
) ![]u8 {
    if (original_packet.len < framing.HEADER_BYTES) {
        return error.PacketTooShort;
    }

    var pos: usize = framing.HEADER_BYTES;
    const qdcount = std.mem.readInt(u16, original_packet[4..6], .big);
    if (qdcount != 1) return error.InvalidQuestionCount;

    const ancount = try ensureRecordCountFits(answer.len);
    const nscount = try ensureRecordCountFits(authority.len);
    const arcount = try ensureRecordCountFits(additional.len);

    var question_name_buf: [dns_name.MAX_PRESENTATION_BYTES]u8 = undefined;
    const question_name = try wire_scan.reconstructNameInto(original_packet, &pos, question_name_buf[0..]);

    if (pos + 4 > original_packet.len) {
        return error.MalformedPacket;
    }
    const qclass = std.mem.readInt(u16, original_packet[pos + 2 ..][0..2], .big);
    pos += 4;
    const sections = [_][]const record_model.ResponseRecord{ answer, authority, additional };
    var response_len = pos;
    var all_question_owners = true;
    for (sections) |section| {
        for (section) |*record| {
            const rdata_len = try calculateRdataLength(record);
            const name_len: usize = if (response_records.canUseQuestionNamePointer(record.name, question_name)) 2 else blk: {
                all_question_owners = false;
                break :blk try dns_name.encodedWireLength(record.name);
            };
            response_len = try checkedAdd(response_len, try checkedAdd(name_len + 10, rdata_len));
        }
    }
    if (response_len > framing.MAX_PAYLOAD_BYTES) return error.ResponseTooLarge;
    const response = try allocator.alloc(u8, response_len);
    errdefer allocator.free(response);

    writeResponsePrefix(response, original_packet[0..pos], rcode, flags_opt, .{
        .answer = ancount,
        .authority = nscount,
        .additional = arcount,
    });
    var out_pos = pos;
    for (sections) |section| {
        out_pos = try writeSection(response, out_pos, section, qclass, question_name, all_question_owners);
    }
    std.debug.assert(out_pos == response_len);

    return response;
}
