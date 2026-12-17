// src/wire/dns/edns/parser.zig - EDNS OPT 记录解析器
const std = @import("std");
const types = @import("types.zig");
const packet_parser = @import("../packet_reader.zig");
const wire_scan = @import("../wire_scan.zig");

pub const OptionView = struct {
    code: types.OptionCode,
    data: []const u8,
};

/// Iterates borrowed EDNS option views without allocating.
pub const OptionIterator = struct {
    rdata: []const u8,
    pos: usize = 0,

    pub fn init(rdata: []const u8) OptionIterator {
        return .{ .rdata = rdata };
    }

    pub fn next(self: *OptionIterator) !?OptionView {
        if (self.pos == self.rdata.len) return null;
        if (self.pos + 4 > self.rdata.len) return error.PacketTooShort;

        const code = std.mem.readInt(u16, self.rdata[self.pos..][0..2], .big);
        const len = std.mem.readInt(u16, self.rdata[self.pos + 2 ..][0..2], .big);
        self.pos += 4;
        if (self.pos + len > self.rdata.len) return error.PacketTooShort;

        const data = self.rdata[self.pos .. self.pos + len];
        self.pos += len;
        return .{ .code = types.OptionCode.fromU16(code), .data = data };
    }
};

const OptRecordView = struct {
    udp_size: u16,
    ttl: u32,
    rdata: []const u8,
};

fn findOptRecord(dns_packet: []const u8) !?OptRecordView {
    const header = try packet_parser.parseHeader(dns_packet);
    var pos = try wire_scan.questionSectionEnd(dns_packet, header.qdcount);
    for (0..header.ancount) |_| {
        const rr = try wire_scan.scanResourceRecord(dns_packet, &pos);
        if (rr.rtype == 41) return error.InvalidEdnsOptSection;
    }
    for (0..header.nscount) |_| {
        const rr = try wire_scan.scanResourceRecord(dns_packet, &pos);
        if (rr.rtype == 41) return error.InvalidEdnsOptSection;
    }

    var found: ?OptRecordView = null;
    for (0..header.arcount) |_| {
        const name_is_root = pos < dns_packet.len and dns_packet[pos] == 0;
        const rr = try wire_scan.scanResourceRecord(dns_packet, &pos);
        if (rr.rtype != 41) continue;
        if (!name_is_root) return error.InvalidEdnsOptName;
        if (found != null) return error.DuplicateEdnsOpt;
        found = .{
            .udp_size = rr.class,
            .ttl = rr.ttl,
            .rdata = dns_packet[rr.rdata_start..rr.rdata_end],
        };
    }
    if (pos != dns_packet.len) return error.TrailingPacketData;
    return found;
}

/// Validates any request OPT record without allocating and returns its EDNS version when present.
pub fn requestOptVersion(dns_packet: []const u8) !?u8 {
    const opt = try findOptRecord(dns_packet) orelse return null;
    var options = OptionIterator.init(opt.rdata);
    while (try options.next()) |_| {}
    return @intCast((opt.ttl >> 16) & 0xff);
}

pub fn udpPayloadSizeFromPacket(dns_packet: []const u8) !?u16 {
    const opt = try findOptRecord(dns_packet) orelse return null;
    var options = OptionIterator.init(opt.rdata);
    while (try options.next()) |_| {}
    return opt.udp_size;
}

pub fn extendedRcodeFromPacket(dns_packet: []const u8) !u8 {
    const opt = try findOptRecord(dns_packet) orelse return 0;
    var options = OptionIterator.init(opt.rdata);
    while (try options.next()) |_| {}
    return @intCast(opt.ttl >> 24);
}

/// 从 DNS 包的 Additional Section 中解析 EDNS OPT 记录
/// 返回 null 表示不存在 EDNS
pub fn parseEdnsFromPacket(
    dns_packet: []const u8,
    allocator: std.mem.Allocator,
) !?types.EdnsOpt {
    const record = try findOptRecord(dns_packet) orelse return null;
    return .{
        .udp_size = record.udp_size,
        .extended_rcode = @intCast((record.ttl >> 24) & 0xff),
        .version = @intCast((record.ttl >> 16) & 0xff),
        .dnssec_ok = ((record.ttl >> 15) & 1) == 1,
        .z = @intCast(record.ttl & 0x7fff),
        .options = try parseEdnsOptions(record.rdata, allocator),
    };
}

/// 解析 EDNS 选项列表（RDATA）
fn parseEdnsOptions(
    rdata: []const u8,
    allocator: std.mem.Allocator,
) ![]types.EdnsOption {
    var options = std.ArrayList(types.EdnsOption).empty;
    errdefer options.deinit(allocator);

    var it = OptionIterator.init(rdata);
    while (try it.next()) |option| {
        try options.append(allocator, .{
            .code = option.code,
            .data = option.data,
        });
    }

    return try options.toOwnedSlice(allocator);
}

/// 查找特定的 EDNS 选项
pub fn findEdnsOption(edns: *const types.EdnsOpt, code: types.OptionCode) ?types.EdnsOption {
    for (edns.options) |option| {
        if (option.code == code) return option;
    }
    return null;
}

/// 检查是否存在特定选项
pub fn hasEdnsOption(edns: *const types.EdnsOpt, code: types.OptionCode) bool {
    return findEdnsOption(edns, code) != null;
}
