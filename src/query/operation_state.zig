// query/operation_state.zig - owned state for continuation query operations

const std = @import("std");
const platform = @import("../platform/mod.zig");
const request_match = @import("../rules/request_match.zig");
const upstream_mod = @import("../upstream/mod.zig");
const upstream_async = upstream_mod.async_operation;
const response_commit = @import("response_commit.zig");

const dns_resolve = platform.compat.dns_resolve;

pub const ForwardState = struct {
    target: ?upstream_mod.Upstream = null,
    packet: []const u8,
    name: []const u8,
    qtype: u16,
    qclass: u16,
    matched_rule_index: ?usize = null,
};

pub const OwnedQuery = struct {
    allocator: std.mem.Allocator,
    storage: []u8,
    packet: []u8,
    name: []u8,
    normalized_name: ?[]u8,
    qtype: u16,
    qclass: u16,
    target_name: []const u8,
    listener_name: ?[]const u8,
    matched_rule_index: ?usize = null,
    packet_cache_key: ?[]u8 = null,
    transport_profile: @import("cache_key.zig").TransportProfile = .datagram,
    policy_epoch: u64,
    cache_write_mode: response_commit.WriteMode,

    pub fn init(allocator: std.mem.Allocator, input: PendingQueryInput) !OwnedQuery {
        const normalized_name = input.normalized_name orelse "";
        const key = input.packet_cache_key orelse "";
        const storage = try std.mem.concat(allocator, u8, &.{ input.packet, input.name, normalized_name, key });
        const name_end = input.packet.len + input.name.len;
        const normalized_end = name_end + normalized_name.len;
        return .{
            .allocator = allocator,
            .storage = storage,
            .packet = storage[0..input.packet.len],
            .name = storage[input.packet.len..name_end],
            .normalized_name = if (input.normalized_name != null) storage[name_end..normalized_end] else null,
            .qtype = input.qtype,
            .qclass = input.qclass,
            .target_name = input.target_name,
            .listener_name = input.listener_name,
            .matched_rule_index = input.matched_rule_index,
            .packet_cache_key = if (input.packet_cache_key != null) storage[normalized_end..] else null,
            .transport_profile = input.transport_profile,
            .policy_epoch = input.policy_epoch,
            .cache_write_mode = input.cache_write_mode,
        };
    }

    pub fn deinit(self: OwnedQuery) void {
        self.allocator.free(self.storage);
    }
};

pub const PendingQueryInput = struct {
    packet: []const u8,
    name: []const u8,
    normalized_name: ?[]const u8,
    qtype: u16,
    qclass: u16,
    target_name: []const u8,
    listener_name: ?[]const u8,
    matched_rule_index: ?usize,
    packet_cache_key: ?[]const u8,
    transport_profile: @import("cache_key.zig").TransportProfile,
    policy_epoch: u64,
    cache_write_mode: response_commit.WriteMode,
};

pub const OriginalRequest = struct {
    allocator: std.mem.Allocator,
    storage: []u8,
    packet: []u8,
    name: []u8,
    qtype: u16,
    qclass: u16,
    listener_name: ?[]const u8,
    source_addr: ?dns_resolve.Address,
    completion_ctx: *anyopaque,
    completion_fn: upstream_async.CompletionFn,
    deadline_ns: ?u64,
    packet_cache_key: ?[]u8,
    transport_profile: @import("cache_key.zig").TransportProfile,
    policy_epoch: u64,
    bypass_cache: bool,
    cache_write_mode: response_commit.WriteMode,
    marks: request_match.MarkList = .empty,

    pub fn deinit(self: *OriginalRequest) void {
        self.allocator.free(self.storage);
        self.marks.deinit(self.allocator);
    }
};

pub fn responseCommitContext(owned: OwnedQuery, request_id: []const u8) response_commit.Context {
    return .{
        .listener_name = owned.listener_name,
        .actual_query_packet = owned.packet,
        .actual_qtype = owned.qtype,
        .actual_qclass = owned.qclass,
        .target_upstream_name = owned.target_name,
        .matched_rule_index = owned.matched_rule_index,
        .packet_cache_key = owned.packet_cache_key,
        .transport_profile = owned.transport_profile,
        .policy_epoch = owned.policy_epoch,
        .normalized_qname = owned.normalized_name,
        .request_id = request_id,
        .original_name = owned.name,
        .original_qtype = owned.qtype,
        .write_mode = owned.cache_write_mode,
    };
}
