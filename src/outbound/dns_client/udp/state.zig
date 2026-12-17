// Shared bounded UDP records and token index preserve socket-local transaction ID quarantine.
const std = @import("std");
const tracker = @import("../async_request_tracker.zig");
const async_driver = @import("../async_driver.zig");

pub const INTERNAL_ID_CAPACITY: usize = std.math.maxInt(u16);

pub const RequestState = struct {
    // Records indexes this socket's TXID; query_token identifies the business request.
    token: u64 = 0,
    query_token: async_driver.QueryToken = 0,
    dns_query: []u8 = &.{},
    query_allocator: std.mem.Allocator = undefined,
    original_id: u16 = 0,
    deadline_ns: ?u64 = null,
    sent: bool = false,
    phase: enum { live, tombstone } = .live,
    prev: ?*@This() = null,
    next: ?*@This() = null,
    send_link: @import("../../../runtime/intrusive_list.zig").Link(@This()) = .{},
    deadline_link: @import("../../../runtime/intrusive_deadline_queue.zig").Node(@This()) = .{},
    expectation: ?@import("../../../wire/dns/response_validation.zig").QueryExpectation = null,

    pub fn id(self: *const @This()) u16 {
        return @intCast(self.token);
    }
};

pub const Records = tracker.Records(RequestState);
pub const TokenKey = struct { owner: *anyopaque, token: async_driver.QueryToken };

pub const Storage = struct {
    records: Records.Storage,
    tokens: std.array_hash_map.Auto(TokenKey, *RequestState),

    pub fn create(allocator: std.mem.Allocator, capacity: usize) !*Storage {
        if (capacity == 0) return error.InvalidCapacity;
        const self = try allocator.create(Storage);
        errdefer allocator.destroy(self);
        var records = try Records.Storage.init(allocator, capacity);
        errdefer records.deinit();
        var tokens: std.array_hash_map.Auto(TokenKey, *RequestState) = .empty;
        errdefer tokens.deinit(allocator);
        try tokens.ensureTotalCapacity(allocator, capacity);
        self.* = .{ .records = records, .tokens = tokens };
        return self;
    }

    pub fn destroy(self: *Storage) void {
        std.debug.assert(self.tokens.count() == 0);
        const allocator = self.records.allocator;
        self.tokens.deinit(allocator);
        self.records.deinit();
        allocator.destroy(self);
    }
};
