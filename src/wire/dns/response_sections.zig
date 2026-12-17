// DNS response section parsing cache.

const std = @import("std");
const packet_reader = @import("packet_reader.zig");
const packet_types = @import("packet_types.zig");
const wire_scan = @import("wire_scan.zig");

pub const Section = enum {
    answer,
    authority,
    additional,
};

pub const Cache = struct {
    allocator: std.mem.Allocator,
    parsed: [3]bool = .{ false, false, false },
    offsets: [3]?usize = .{ null, null, null },
    records: [3][]packet_types.DnsResourceRecord = .{
        &[_]packet_types.DnsResourceRecord{},
        &[_]packet_types.DnsResourceRecord{},
        &[_]packet_types.DnsResourceRecord{},
    },

    pub fn init(allocator: std.mem.Allocator) Cache {
        return .{ .allocator = allocator };
    }

    pub fn deinit(self: *Cache) void {
        self.reset();
    }

    pub fn reset(self: *Cache) void {
        for (&self.records) |*rrs| {
            freeParsedRecords(self.allocator, rrs.*);
            rrs.* = &[_]packet_types.DnsResourceRecord{};
        }
        self.parsed = .{ false, false, false };
        self.offsets = .{ null, null, null };
    }

    pub fn getSection(
        self: *Cache,
        section: Section,
        response_packet: []const u8,
        header: packet_types.DnsHeader,
    ) ![]const packet_types.DnsResourceRecord {
        const idx = sectionIndex(section);
        if (!self.parsed[idx]) {
            try self.ensureSectionOffset(idx, response_packet, header);
            var pos = self.offsets[idx].?;
            self.records[idx] = try self.parseRecords(response_packet, &pos, sectionRecordCount(header, idx));
            self.parsed[idx] = true;
            if (idx + 1 < self.offsets.len and self.offsets[idx + 1] == null) self.offsets[idx + 1] = pos;
        }
        return self.records[idx];
    }

    fn ensureSectionOffset(self: *Cache, idx: usize, response_packet: []const u8, header: packet_types.DnsHeader) !void {
        if (self.offsets[0] == null) self.offsets[0] = try wire_scan.questionSectionEnd(response_packet, header.qdcount);
        for (0..idx) |previous_idx| {
            if (self.offsets[previous_idx + 1] != null) continue;
            var pos = self.offsets[previous_idx].?;
            try skipRecords(response_packet, &pos, sectionRecordCount(header, previous_idx));
            self.offsets[previous_idx + 1] = pos;
        }
    }

    fn parseRecords(self: *Cache, response_packet: []const u8, pos: *usize, count: u16) ![]packet_types.DnsResourceRecord {
        try validateMinRecordSpace(response_packet, pos.*, count);
        if (count == 0) return &.{};

        const parsed_records = try self.allocator.alloc(packet_types.DnsResourceRecord, count);
        var initialized: usize = 0;
        errdefer {
            freeRecordNames(self.allocator, parsed_records[0..initialized]);
            self.allocator.free(parsed_records);
        }
        for (parsed_records) |*record| {
            record.* = try packet_reader.parseResourceRecord(response_packet, pos, self.allocator);
            initialized += 1;
        }
        return parsed_records;
    }
};

fn sectionIndex(section: Section) usize {
    return switch (section) {
        .answer => 0,
        .authority => 1,
        .additional => 2,
    };
}

fn sectionRecordCount(header: packet_types.DnsHeader, idx: usize) u16 {
    return switch (idx) {
        0 => header.ancount,
        1 => header.nscount,
        2 => header.arcount,
        else => unreachable,
    };
}

fn freeParsedRecords(allocator: std.mem.Allocator, records: []packet_types.DnsResourceRecord) void {
    freeRecordNames(allocator, records);
    if (records.len > 0) allocator.free(records);
}

fn freeRecordNames(allocator: std.mem.Allocator, records: []packet_types.DnsResourceRecord) void {
    for (records) |rr| allocator.free(rr.name);
}

fn validateMinRecordSpace(response_packet: []const u8, pos: usize, count: usize) !void {
    if (pos > response_packet.len) return error.PacketTooShort;
    const remaining = response_packet.len - pos;
    const MIN_RECORD_WIRE_BYTES: usize = 11;
    if (count > remaining / MIN_RECORD_WIRE_BYTES) return error.PacketTooShort;
}

fn skipRecords(response_packet: []const u8, pos: *usize, count: u16) !void {
    try validateMinRecordSpace(response_packet, pos.*, count);
    for (0..count) |_| {
        _ = try wire_scan.scanResourceRecord(response_packet, pos);
    }
}
