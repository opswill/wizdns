// DNS response resource record encoding helpers.

const std = @import("std");
const dns_name = @import("name.zig");
const framing = @import("framing.zig");
const record_model = @import("response_record.zig");

fn checkedAdd(a: usize, b: usize) !usize {
    return std.math.add(usize, a, b) catch error.ResponseTooLarge;
}

fn encodedTxtLength(text_len: usize) !usize {
    const segment_count = @max(@as(usize, 1), @divCeil(@as(usize, text_len), 255));
    return checkedAdd(text_len, segment_count);
}

pub fn resolveReplyRecordName(record: *const record_model.ResponseRecord, question_name: []const u8) []const u8 {
    if (record.name.len == 0) return question_name;
    return record.name;
}

fn stripTrailingDot(name: []const u8) []const u8 {
    if (name.len > 1 and name[name.len - 1] == '.') return name[0 .. name.len - 1];
    return name;
}

pub fn canUseQuestionNamePointer(name: []const u8, question_name: []const u8) bool {
    return std.ascii.eqlIgnoreCase(stripTrailingDot(name), stripTrailingDot(question_name));
}

pub fn encodedReplyRecordNameLength(record: *const record_model.ResponseRecord, question_name: []const u8) !usize {
    const name = resolveReplyRecordName(record, question_name);
    return if (canUseQuestionNamePointer(name, question_name)) 2 else try dns_name.encodedWireLength(name);
}

/// 写入一个资源记录 section（answer/authority/additional 共用）。
pub fn writeSection(
    response: []u8,
    start_pos: usize,
    records: []const record_model.ResponseRecord,
    qclass: u16,
    question_name: []const u8,
) !usize {
    var out_pos = start_pos;
    for (records) |record| {
        const name = resolveReplyRecordName(&record, question_name);
        if (canUseQuestionNamePointer(name, question_name)) {
            std.mem.writeInt(u16, response[out_pos..][0..2], framing.QUESTION_NAME_POINTER, .big);
            out_pos += 2;
        } else {
            out_pos = try encodeDomainName(response, out_pos, name);
        }
        std.mem.writeInt(u16, response[out_pos..][0..2], @backingInt(record.rtype), .big);
        out_pos += 2;
        std.mem.writeInt(u16, response[out_pos..][0..2], qclass, .big);
        out_pos += 2;
        std.mem.writeInt(u32, response[out_pos..][0..4], record.ttl, .big);
        out_pos += 4;
        const rdata_len = try calculateRdataLength(&record);
        std.mem.writeInt(u16, response[out_pos..][0..2], @intCast(rdata_len), .big);
        out_pos += 2;
        out_pos = try writeRdata(response, out_pos, &record);
    }
    return out_pos;
}

/// 计算 RDATA 长度
pub fn calculateRdataLength(record: *const record_model.ResponseRecord) !usize {
    return switch (record.rdata) {
        .A => 4,
        .AAAA => 16,
        .CNAME => |target| try dns_name.encodedWireLength(target),
        .NS => |ns| try dns_name.encodedWireLength(ns),
        .PTR => |ptr| try dns_name.encodedWireLength(ptr),
        .MX => |mx| 2 + try dns_name.encodedWireLength(mx.exchange),
        .TXT => |txt| try encodedTxtLength(txt.len),
        .SOA => |soa| try checkedAdd(try checkedAdd(try dns_name.encodedWireLength(soa.mname), try dns_name.encodedWireLength(soa.rname)), 20),
        .SRV => |srv| 6 + try dns_name.encodedWireLength(srv.target),
        else => error.UnsupportedRecordType,
    };
}

/// 写入 RDATA 到响应包
pub fn writeRdata(
    response: []u8,
    pos: usize,
    record: *const record_model.ResponseRecord,
) !usize {
    var ans_pos = pos;

    switch (record.rdata) {
        .A => |addr| {
            @memcpy(response[ans_pos .. ans_pos + 4], &addr);
            ans_pos += 4;
        },
        .AAAA => |addr| {
            @memcpy(response[ans_pos .. ans_pos + 16], &addr);
            ans_pos += 16;
        },
        .CNAME => |target| {
            ans_pos = try encodeDomainName(response, ans_pos, target);
        },
        .NS => |ns| {
            ans_pos = try encodeDomainName(response, ans_pos, ns);
        },
        .PTR => |ptr| {
            ans_pos = try encodeDomainName(response, ans_pos, ptr);
        },
        .MX => |mx| {
            std.mem.writeInt(u16, response[ans_pos..][0..2], mx.priority, .big);
            ans_pos += 2;
            ans_pos = try encodeDomainName(response, ans_pos, mx.exchange);
        },
        .TXT => |txt| {
            if (txt.len == 0) {
                response[ans_pos] = 0;
                ans_pos += 1;
            } else {
                var remaining = txt;
                while (remaining.len > 0) {
                    const segment_len = @min(remaining.len, 255);
                    response[ans_pos] = @intCast(segment_len);
                    ans_pos += 1;
                    @memcpy(response[ans_pos .. ans_pos + segment_len], remaining[0..segment_len]);
                    ans_pos += segment_len;
                    remaining = remaining[segment_len..];
                }
            }
        },
        .SOA => |soa| {
            ans_pos = try encodeDomainName(response, ans_pos, soa.mname);
            ans_pos = try encodeDomainName(response, ans_pos, soa.rname);
            std.mem.writeInt(u32, response[ans_pos..][0..4], soa.serial, .big);
            ans_pos += 4;
            std.mem.writeInt(u32, response[ans_pos..][0..4], soa.refresh, .big);
            ans_pos += 4;
            std.mem.writeInt(u32, response[ans_pos..][0..4], soa.retry, .big);
            ans_pos += 4;
            std.mem.writeInt(u32, response[ans_pos..][0..4], soa.expire, .big);
            ans_pos += 4;
            std.mem.writeInt(u32, response[ans_pos..][0..4], soa.minimum, .big);
            ans_pos += 4;
        },
        .SRV => |srv| {
            std.mem.writeInt(u16, response[ans_pos..][0..2], srv.priority, .big);
            ans_pos += 2;
            std.mem.writeInt(u16, response[ans_pos..][0..2], srv.weight, .big);
            ans_pos += 2;
            std.mem.writeInt(u16, response[ans_pos..][0..2], srv.port, .big);
            ans_pos += 2;
            ans_pos = try encodeDomainName(response, ans_pos, srv.target);
        },
        else => return error.UnsupportedRecordType,
    }

    return ans_pos;
}

/// 将域名编码为 DNS label 格式
pub fn encodeDomainName(response: []u8, pos: usize, domain: []const u8) !usize {
    var ans_pos = pos;
    const wire_len = try dns_name.encodedWireLength(domain);
    if (pos > response.len or wire_len > response.len - pos) return error.BufferOverflow;

    if (domain.len == 0 or std.mem.eql(u8, domain, ".")) {
        response[ans_pos] = 0;
        return ans_pos + 1;
    }

    var remaining = domain;
    if (remaining[remaining.len - 1] == '.') {
        remaining = remaining[0 .. remaining.len - 1];
    }

    while (remaining.len > 0) {
        const dot_idx = std.mem.findScalar(u8, remaining, '.') orelse remaining.len;

        const label = remaining[0..dot_idx];
        response[ans_pos] = @intCast(label.len);
        ans_pos += 1;
        @memcpy(response[ans_pos .. ans_pos + label.len], label);
        ans_pos += label.len;

        if (dot_idx < remaining.len) {
            remaining = remaining[dot_idx + 1 ..];
        } else {
            break;
        }
    }

    response[ans_pos] = 0;
    return ans_pos + 1;
}
