// src/wire/dns/response_builder.zig - DNS 拒绝、hosts 与 zone 响应构造

const std = @import("std");
const packet_parser = @import("packet_reader.zig");
const response_records = @import("response_records.zig");
const wire_scan = @import("wire_scan.zig");
const record_model = @import("response_record.zig");
const ip_literal = @import("ip_literal.zig");
const rr_types = @import("rr_types.zig");
const framing = @import("framing.zig");

const calculateRdataLength = response_records.calculateRdataLength;
const encodedReplyRecordNameLength = response_records.encodedReplyRecordNameLength;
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

/// 将超出 UDP payload 上限的响应缩减为带 TC 标志的 Header + Question。
/// 未截断时借用 response；否则借用 out，后者只需容纳实际截断结果。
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

/// 构建 DNS 拒绝响应包
/// - 保留原始请求的 ID 和 Question
/// - 设置 QR=1（响应）和指定的 RCODE
/// - Answer/Authority/Additional Sections 为空
pub fn buildRejectResponse(
    original_packet: []const u8,
    rcode: u8,
    allocator: std.mem.Allocator,
) ![]u8 {
    if (original_packet.len < framing.HEADER_BYTES) {
        return error.PacketTooShort;
    }

    // 解析原始包的 Question 部分以获取其长度
    var pos: usize = framing.HEADER_BYTES;
    const qdcount = std.mem.readInt(u16, original_packet[4..6], .big);

    if (qdcount == 0) {
        return buildHeaderOnlyResponse(original_packet, rcode, allocator);
    }

    // 跳过所有 Question 以确定 Question Section 的总长度
    pos = wire_scan.questionSectionEnd(original_packet, qdcount) catch return error.MalformedPacket;

    const question_section_len = pos - framing.HEADER_BYTES;
    const response_len = try checkedAdd(framing.HEADER_BYTES, question_section_len);

    // 分配响应包内存
    var response = try allocator.alloc(u8, response_len);
    errdefer allocator.free(response);

    // 1. 复制 Transaction ID
    @memcpy(response[0..2], original_packet[0..2]);

    // 2. 设置 Flags
    // 保留请求 OPCODE 和 RD，其余响应位由错误响应决定。
    const request_flags = std.mem.readInt(u16, original_packet[2..4], .big);
    const flags: u16 = 0x8000 | (request_flags & 0x7900) | (@as(u16, rcode) & 0x0f);
    std.mem.writeInt(u16, response[2..4], flags, .big);

    // 3. 设置计数器
    std.mem.writeInt(u16, response[4..6], qdcount, .big); // QDCOUNT
    std.mem.writeInt(u16, response[6..8], 0, .big); // ANCOUNT = 0
    std.mem.writeInt(u16, response[8..10], 0, .big); // NSCOUNT = 0
    std.mem.writeInt(u16, response[10..12], 0, .big); // ARCOUNT = 0

    // 4. 复制 Question Section
    @memcpy(response[framing.HEADER_BYTES..], original_packet[framing.HEADER_BYTES .. framing.HEADER_BYTES + question_section_len]);

    return response;
}

/// 构建保留请求 ID、OPCODE 和 RD 位的 header-only 错误响应。
pub fn buildHeaderOnlyResponse(original_packet: []const u8, rcode: u8, allocator: std.mem.Allocator) ![]u8 {
    if (original_packet.len < framing.HEADER_BYTES) return error.PacketTooShort;
    const response = try allocator.alloc(u8, framing.HEADER_BYTES);
    @memcpy(response[0..2], original_packet[0..2]);
    const request_flags = std.mem.readInt(u16, original_packet[2..4], .big);
    const flags: u16 = 0x8000 | (request_flags & 0x7900) | (@as(u16, rcode) & 0x0f);
    std.mem.writeInt(u16, response[2..4], flags, .big);
    @memset(response[4..framing.HEADER_BYTES], 0);
    return response;
}

/// Builds an RFC 6891 section 6.1.3 BADVERS (extended RCODE 16) response with a version-0 OPT record.
pub fn buildBadVersResponse(original_packet: []const u8, allocator: std.mem.Allocator) ![]u8 {
    if (original_packet.len < framing.HEADER_BYTES) return error.PacketTooShort;

    const qdcount = std.mem.readInt(u16, original_packet[4..6], .big);
    const question_end = if (qdcount == 0)
        framing.HEADER_BYTES
    else
        wire_scan.questionSectionEnd(original_packet, qdcount) catch framing.HEADER_BYTES;
    const question_section_len = question_end - framing.HEADER_BYTES;
    const copied_qdcount: u16 = if (question_section_len == 0) 0 else qdcount;

    // 11-byte empty OPT record: root name (1) + TYPE OPT (2) + UDP size (2) + TTL (4) + RDLENGTH 0 (2).
    const opt_len: usize = 11;
    const response_len = try checkedAdd(try checkedAdd(framing.HEADER_BYTES, question_section_len), opt_len);
    if (response_len > framing.MAX_PAYLOAD_BYTES) return error.ResponseTooLarge;

    const response = try allocator.alloc(u8, response_len);
    errdefer allocator.free(response);

    @memcpy(response[0..2], original_packet[0..2]);
    const request_flags = std.mem.readInt(u16, original_packet[2..4], .big);
    // QR=1, preserve OPCODE and RD, lower 4 bits of RCODE=0 (upper 8 bits = 1 in OPT -> 16 = BADVERS).
    const flags: u16 = 0x8000 | (request_flags & 0x7900);
    std.mem.writeInt(u16, response[2..4], flags, .big);
    std.mem.writeInt(u16, response[4..6], copied_qdcount, .big);
    std.mem.writeInt(u16, response[6..8], 0, .big);
    std.mem.writeInt(u16, response[8..10], 0, .big);
    std.mem.writeInt(u16, response[10..12], 1, .big);

    if (question_section_len > 0) {
        @memcpy(response[framing.HEADER_BYTES .. framing.HEADER_BYTES + question_section_len], original_packet[framing.HEADER_BYTES..question_end]);
    }

    var opt_pos = framing.HEADER_BYTES + question_section_len;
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

    const question_section_len = pos - framing.HEADER_BYTES;

    if (qtype != 1 and qtype != 28) {
        return error.UnsupportedQueryType;
    }

    const is_ipv4_query = (qtype == rr_types.QueryType.A.toU16());
    const rdata_len: u16 = if (is_ipv4_query) 4 else 16;
    const answer_rr_len = 2 + 2 + 2 + 4 + 2 + rdata_len;
    const ancount = try ensureRecordCountFits(ip_strs.len);

    const answers_len = try checkedMul(answer_rr_len, ip_strs.len);
    const response_len = try checkedAdd(try checkedAdd(framing.HEADER_BYTES, question_section_len), answers_len);
    if (response_len > framing.MAX_PAYLOAD_BYTES) return error.ResponseTooLarge;
    var response = try allocator.alloc(u8, response_len);
    errdefer allocator.free(response);

    @memcpy(response[0..2], original_packet[0..2]);

    const original_flags = std.mem.readInt(u16, original_packet[2..4], .big);
    const opcode: u16 = (original_flags >> 11) & 0x0F;
    const rd_bit: u16 = (original_flags >> 8) & 0x01;
    var flags: u16 = 0x8000;
    flags |= opcode << 11;
    flags |= @as(u16, @intFromBool(flags_opt.aa)) << 10;
    flags |= rd_bit << 8;
    flags |= @as(u16, @intFromBool(flags_opt.ra)) << 7;
    flags |= @as(u16, @intFromBool(flags_opt.ad)) << 5;
    flags |= @as(u16, @intFromBool(flags_opt.cd)) << 4;
    std.mem.writeInt(u16, response[2..4], flags, .big);

    std.mem.writeInt(u16, response[4..6], 1, .big);
    std.mem.writeInt(u16, response[6..8], ancount, .big);
    std.mem.writeInt(u16, response[8..10], 0, .big);
    std.mem.writeInt(u16, response[10..12], 0, .big);

    @memcpy(response[framing.HEADER_BYTES .. framing.HEADER_BYTES + question_section_len], original_packet[framing.HEADER_BYTES .. framing.HEADER_BYTES + question_section_len]);

    var ans_pos: usize = framing.HEADER_BYTES + question_section_len;

    for (ip_strs) |ip_str| {
        const parsed_ip = ip_literal.parse(ip_str) catch {
            return error.InvalidIpAddress;
        };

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
            switch (parsed_ip) {
                .ip4 => |bytes| @memcpy(response[ans_pos .. ans_pos + 4], &bytes),
                else => return error.InvalidIpAddress,
            }
            ans_pos += 4;
        } else {
            switch (parsed_ip) {
                .ip6 => |bytes| @memcpy(response[ans_pos .. ans_pos + 16], &bytes),
                else => return error.InvalidIpAddress,
            }
            ans_pos += 16;
        }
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

/// reply 构造使用的 flags（命名类型，避免匿名 struct 造成调用方类型不匹配）
pub const ReplyFlags = struct {
    aa: bool = false,
    ra: bool = false,
    ad: bool = false,
    cd: bool = false,
};

/// 构建通用 reply 响应包（支持 Answer/Authority/Additional 三段）
///
/// 说明：
/// - 保留原始请求的 ID 与 Question
/// - 默认保留 RD 位；其它 flags 可通过参数显式设置
/// - 对与 Question 同名的记录使用压缩指针，减少构包和包体积开销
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

    // 解析原始包获取 Question 信息
    var pos: usize = framing.HEADER_BYTES;
    const qdcount = std.mem.readInt(u16, original_packet[4..6], .big);
    if (qdcount != 1) return error.InvalidQuestionCount;

    const ancount = try ensureRecordCountFits(answer.len);
    const nscount = try ensureRecordCountFits(authority.len);
    const arcount = try ensureRecordCountFits(additional.len);

    var question_name_buf: [255]u8 = undefined;
    const question_name = try wire_scan.reconstructNameInto(original_packet, &pos, question_name_buf[0..]);

    // 读取 QCLASS
    if (pos + 4 > original_packet.len) {
        return error.MalformedPacket;
    }
    const qclass = std.mem.readInt(u16, original_packet[pos + 2 ..][0..2], .big);
    pos += 4;
    const question_section_len = pos - framing.HEADER_BYTES;

    // 计算各 section 的长度
    var answer_len: usize = 0;
    for (answer) |record| {
        const rdata_len = try calculateRdataLength(&record);
        answer_len = try checkedAdd(answer_len, try checkedAdd(try encodedReplyRecordNameLength(&record, question_name) + 2 + 2 + 4 + 2, rdata_len));
    }
    var authority_len: usize = 0;
    for (authority) |record| {
        const rdata_len = try calculateRdataLength(&record);
        authority_len = try checkedAdd(authority_len, try checkedAdd(try encodedReplyRecordNameLength(&record, question_name) + 2 + 2 + 4 + 2, rdata_len));
    }
    var additional_len: usize = 0;
    for (additional) |record| {
        const rdata_len = try calculateRdataLength(&record);
        additional_len = try checkedAdd(additional_len, try checkedAdd(try encodedReplyRecordNameLength(&record, question_name) + 2 + 2 + 4 + 2, rdata_len));
    }

    const response_len = try checkedAdd(try checkedAdd(try checkedAdd(try checkedAdd(framing.HEADER_BYTES, question_section_len), answer_len), authority_len), additional_len);
    if (response_len > framing.MAX_PAYLOAD_BYTES) return error.ResponseTooLarge;
    var response = try allocator.alloc(u8, response_len);
    errdefer allocator.free(response);

    // Header
    @memcpy(response[0..2], original_packet[0..2]); // ID

    const original_flags = std.mem.readInt(u16, original_packet[2..4], .big);
    const opcode: u16 = (original_flags >> 11) & 0x0F;
    const rd_bit: u16 = (original_flags >> 8) & 0x01;

    var flags: u16 = 0;
    flags |= 0x8000; // QR=1
    flags |= opcode << 11;
    flags |= (@as(u16, @intFromBool(flags_opt.aa)) << 10);
    flags |= (@as(u16, 0) << 9); // TC=0
    flags |= (rd_bit << 8);
    flags |= (@as(u16, @intFromBool(flags_opt.ra)) << 7);
    flags |= (@as(u16, 0) << 6); // Z=0
    flags |= (@as(u16, @intFromBool(flags_opt.ad)) << 5);
    flags |= (@as(u16, @intFromBool(flags_opt.cd)) << 4);
    flags |= (@as(u16, rcode) & 0x0F);
    std.mem.writeInt(u16, response[2..4], flags, .big);

    std.mem.writeInt(u16, response[4..6], 1, .big); // 复制唯一 Question
    std.mem.writeInt(u16, response[6..8], ancount, .big);
    std.mem.writeInt(u16, response[8..10], nscount, .big);
    std.mem.writeInt(u16, response[10..12], arcount, .big);

    // Question
    @memcpy(response[framing.HEADER_BYTES .. framing.HEADER_BYTES + question_section_len], original_packet[framing.HEADER_BYTES .. framing.HEADER_BYTES + question_section_len]);

    // 写入 RR sections
    var out_pos: usize = framing.HEADER_BYTES + question_section_len;
    out_pos = try writeSection(response, out_pos, answer, qclass, question_name);
    out_pos = try writeSection(response, out_pos, authority, qclass, question_name);
    out_pos = try writeSection(response, out_pos, additional, qclass, question_name);

    std.debug.assert(out_pos == response_len);

    return response;
}
