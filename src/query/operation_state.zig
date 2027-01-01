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
    response_cache_key: ?[]u8,
    qtype: u16,
    target_name: []const u8,
    listener_name: ?[]const u8,
    matched_rule_index: ?usize = null,
    packet_cache_key: ?[]u8 = null,
    policy_epoch: u64,
    cache_write_mode: response_commit.WriteMode,

    pub fn init(allocator: std.mem.Allocator, input: PendingQueryInput) !OwnedQuery {
        const response_cache_key = input.response_cache_key orelse "";
        const key = input.packet_cache_key orelse "";
        // A resumed operation retains its original request until after pending cleanup.
        const original = input.borrowed_original;
        const storage = if (original != null) try allocator.dupe(u8, response_cache_key) else try std.mem.concat(allocator, u8, &.{ input.packet, input.name, response_cache_key, key, input.lower_tail });
        const name_end = if (original != null) 0 else input.packet.len + input.name.len;
        const response_key_end = name_end + response_cache_key.len;
        return .{
            .allocator = allocator,
            .storage = storage,
            .packet = if (original) |orig| orig.packet else storage[0..input.packet.len],
            .name = if (original) |orig| orig.name else storage[input.packet.len..name_end],
            .response_cache_key = if (input.response_cache_key != null) storage[name_end..response_key_end] else null,
            .qtype = input.qtype,
            .target_name = input.target_name,
            .listener_name = input.listener_name,
            .matched_rule_index = input.matched_rule_index,
            .packet_cache_key = if (original) |orig| orig.packet_cache_key else if (input.packet_cache_key != null) storage[response_key_end..][0..key.len] else null,
            .policy_epoch = input.policy_epoch,
            .cache_write_mode = input.cache_write_mode,
        };
    }

    pub fn deinit(self: OwnedQuery) void {
        self.allocator.free(self.storage);
    }
};

pub const PendingQueryInput = struct {
    borrowed_original: ?*const OriginalRequest,
    packet: []const u8,
    name: []const u8,
    response_cache_key: ?[]const u8,
    qtype: u16,
    target_name: []const u8,
    listener_name: ?[]const u8,
    matched_rule_index: ?usize,
    packet_cache_key: ?[]const u8,
    lower_tail: []const u8,
    policy_epoch: u64,
    cache_write_mode: response_commit.WriteMode,
};

pub const OriginalRequest = struct {
    wire_name_len: u8,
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
    opt: @import("../wire/dns/edns/parser.zig").Summary,
    header: @import("../wire/dns/packet_types.zig").DnsHeader,
    has_lower_tail: bool,
    marks: request_match.MarkList = .empty,

    pub fn deinit(self: *OriginalRequest) void {
        self.allocator.free(self.storage);
        self.marks.deinit(self.allocator);
    }
};

pub fn responseCommitContext(owned: OwnedQuery, request_id: []const u8) response_commit.Context {
    return .{
        .listener_name = owned.listener_name,
        .actual_qtype = owned.qtype,
        .target_upstream_name = owned.target_name,
        .packet_cache_key = owned.packet_cache_key,
        .policy_epoch = owned.policy_epoch,
        .response_cache_key = owned.response_cache_key,
        .request_id = request_id,
        .original_name = owned.name,
        .original_qtype = owned.qtype,
        .write_mode = owned.cache_write_mode,
    };
}
