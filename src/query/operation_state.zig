// query/operation_state.zig - owned state for continuation query operations

const std = @import("std");
const platform = @import("../platform/mod.zig");
const request_match = @import("../rules/request_match.zig");
const upstream_mod = @import("../upstream/mod.zig");
const upstream_async = upstream_mod.async_operation;
const cache_key = @import("cache_key.zig");

const dns_resolve = platform.compat.dns_resolve;

pub const ForwardState = struct {
    target: ?upstream_mod.Upstream = null,
    cache_allowed: bool = true,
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
    qtype: u16,
    cache_context: ?cache_key.Context,
    target_name: []const u8,
    listener_name: ?[]const u8,
    matched_rule_index: ?usize = null,
    policy_epoch: u64,

    pub fn init(allocator: std.mem.Allocator, input: PendingQueryInput) !OwnedQuery {
        // A resumed operation retains its original request until after pending cleanup.
        const original = input.borrowed_original;
        const storage: []u8 = if (original != null) &.{} else try std.mem.concat(allocator, u8, &.{ input.packet, input.name, input.lower_tail });
        const name_end = if (original != null) 0 else input.packet.len + input.name.len;
        return .{
            .allocator = allocator,
            .storage = storage,
            .packet = if (original) |orig| orig.packet else storage[0..input.packet.len],
            .name = if (original) |orig| orig.name else storage[input.packet.len..name_end],
            .qtype = input.qtype,
            .cache_context = input.cache_context,
            .target_name = input.target_name,
            .listener_name = input.listener_name,
            .matched_rule_index = input.matched_rule_index,
            .policy_epoch = input.policy_epoch,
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
    qtype: u16,
    cache_context: ?cache_key.Context,
    target_name: []const u8,
    listener_name: ?[]const u8,
    matched_rule_index: ?usize,
    lower_tail: []const u8,
    policy_epoch: u64,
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
    transport_profile: cache_key.TransportProfile,
    policy_epoch: u64,
    opt: @import("../wire/dns/edns/parser.zig").Summary,
    header: @import("../wire/dns/packet_types.zig").DnsHeader,
    has_lower_tail: bool,
    marks: request_match.MarkList = .empty,

    pub fn deinit(self: *OriginalRequest) void {
        self.allocator.free(self.storage);
        self.marks.deinit(self.allocator);
    }
};
