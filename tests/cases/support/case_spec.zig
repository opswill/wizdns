// Test support for case spec.

const std = @import("std");
const ResponseRecord = @import("wizdns").wire.dns.response_record.ResponseRecord;

pub const CaseFiles = struct {
    name: []const u8,
    config_json: []const u8,
    queries_json: []const u8,
    expect_json: []const u8,
};

pub const Query = struct {
    protocol: []const u8 = "udp",
    qname: []const u8,
    qtype: u16 = 1,
    timeout_ms: u32 = 5000,
    edns: ?QueryEdns = null,
};

const QueryEdns = struct {
    dnssec_ok: bool = false,
    ecs: ?[]const u8 = null,
};

pub const Expect = struct {
    rcode: u16 = 0,
    timeout: bool = false,
    answer_ip: ?[]const u8 = null,
    answer_ttl: ?u32 = null,
};

const MockUdpFixedA = struct {
    answer_ip: []const u8,
};

pub const MockUdpConfig = struct {
    reject_rcode: ?u8 = null,
    fixed_a: ?MockUdpFixedA = null,
    reply: ?MockUdpReply = null,
};

pub const MockUdpReply = struct {
    rcode: u8 = 0,
    answer: []const ResponseRecord = &.{},
    authority: []const ResponseRecord = &.{},
    additional: []const ResponseRecord = &.{},
};

pub const QueryList = struct {
    queries: []Query,
};

pub const ExpectList = struct {
    mock_udp: ?MockUdpConfig = null,
    expect: []Expect,
};

pub fn parseJson(comptime T: type, allocator: std.mem.Allocator, bytes: []const u8) !std.json.Parsed(T) {
    return try std.json.parseFromSlice(T, allocator, bytes, .{});
}
