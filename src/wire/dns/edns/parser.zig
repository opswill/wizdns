// EDNS OPT record parsing.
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

/// Offsets survive ownership transfers and TXID restoration. Zero means no OPT.
pub const Summary = struct {
    rdata_start: u16 = 0,
    presence: types.Presence = .{},
    presence_only: bool = false,

    pub fn observe(self: *Summary, packet: []const u8, rr: wire_scan.ResourceRecordInfo) !void {
        if (packet[rr.start] != 0) return error.InvalidEdnsOptName;
        if (self.rdata_start != 0) return error.DuplicateEdnsOpt;
        self.rdata_start = std.math.cast(u16, rr.rdata_start) orelse return error.PacketTooLong;
        var it = OptionIterator.init(packet[rr.rdata_start..rr.rdata_end]);
        self.presence_only = true;
        while (try it.next()) |option| {
            self.presence.note(option.code);
            if (option.code != .COOKIE and option.code != .PADDING) self.presence_only = false;
        }
    }

    /// Only for the unchanged packet scanned by observe.
    pub fn view(self: Summary, packet: []const u8) ?types.EdnsOpt {
        const start: usize = self.rdata_start;
        if (start == 0) return null;
        const fields = packet[start - 8 .. start];
        const len = std.mem.readInt(u16, fields[6..8], .big);
        const flags = std.mem.readInt(u16, fields[4..6], .big);
        return .{
            .udp_size = std.mem.readInt(u16, fields[0..2], .big),
            .extended_rcode = fields[2],
            .version = fields[3],
            .dnssec_ok = flags & 0x8000 != 0,
            .z = @truncate(flags),
            .presence = self.presence,
            .raw_options = packet[start..][0..len],
            .options = &.{},
        };
    }
};

fn findOptRecord(dns_packet: []const u8, offsets: ?*[3]?usize) !Summary {
    const header = try packet_parser.parseHeader(dns_packet);
    var pos = try wire_scan.questionSectionEnd(dns_packet, header.qdcount);
    if (offsets) |out| out[0] = pos;
    for (0..header.ancount) |_| {
        const rr = try wire_scan.scanResourceRecord(dns_packet, &pos);
        if (rr.rtype == 41) return error.InvalidEdnsOptSection;
    }
    if (offsets) |out| out[1] = pos;
    for (0..header.nscount) |_| {
        const rr = try wire_scan.scanResourceRecord(dns_packet, &pos);
        if (rr.rtype == 41) return error.InvalidEdnsOptSection;
    }

    if (offsets) |out| out[2] = pos;
    var found: Summary = .{};
    for (0..header.arcount) |_| {
        const rr = try wire_scan.scanResourceRecord(dns_packet, &pos);
        if (rr.rtype != 41) continue;
        try found.observe(dns_packet, rr);
    }
    if (pos != dns_packet.len) return error.TrailingPacketData;
    return found;
}

/// Validates any request OPT record without allocating and returns its EDNS version when present.
pub fn requestOptVersion(dns_packet: []const u8) !?u8 {
    const opt = try parseView(dns_packet, null) orelse return null;
    return opt.version;
}

pub fn udpPayloadSizeFromPacket(dns_packet: []const u8) !?u16 {
    const opt = try parseView(dns_packet, null) orelse return null;
    return opt.udp_size;
}

pub fn extendedRcodeFromPacket(dns_packet: []const u8) !u8 {
    const opt = try parseView(dns_packet, null) orelse return 0;
    return opt.extended_rcode;
}

/// Returns null when no OPT record is present.
pub fn parseEdnsFromPacket(
    dns_packet: []const u8,
    allocator: std.mem.Allocator,
) !?types.EdnsOpt {
    return parseView(dns_packet, allocator);
}

/// A null allocator retains only the OPT header but still validates every option.
pub fn parseView(dns_packet: []const u8, allocator: ?std.mem.Allocator) !?types.EdnsOpt {
    return parseViewWithOffsets(dns_packet, allocator, null);
}

/// Reuse the validating scan for subsequent RR matching on the same packet.
pub fn parseViewWithOffsets(dns_packet: []const u8, allocator: ?std.mem.Allocator, offsets: ?*[3]?usize) !?types.EdnsOpt {
    const summary = try findOptRecord(dns_packet, offsets);
    var view = summary.view(dns_packet) orelse return null;
    if (allocator) |a| {
        view.options = try parseEdnsOptions(view.raw_options, a);
        view.raw_options = &.{};
    }
    return view;
}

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

pub fn findEdnsOption(edns: *const types.EdnsOpt, code: types.OptionCode) ?types.EdnsOption {
    var it = OptionIterator.init(edns.raw_options);
    while (it.next() catch unreachable) |option| {
        if (option.code == code) return .{ .code = code, .data = option.data };
    }
    for (edns.options) |option| {
        if (option.code == code) return option;
    }
    return null;
}

pub fn hasEdnsOption(edns: *const types.EdnsOpt, code: types.OptionCode) bool {
    if (edns.raw_options.len != 0) switch (code) {
        .CLIENT_SUBNET => return edns.presence.ecs,
        .COOKIE => return edns.presence.cookie,
        .PADDING => return edns.presence.padding,
        else => {},
    };
    return findEdnsOption(edns, code) != null;
}
