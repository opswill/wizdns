// HTTP/2 async query context records.

const std = @import("std");
const query_mod = @import("../../../query/mod.zig");
const platform = @import("../../../platform/mod.zig");

const dns_resolve = platform.compat.dns_resolve;

pub const QueryAsyncState = struct {
    request_allocator: std.mem.Allocator,
    async_refs: std.atomic.Value(usize) = std.atomic.Value(usize).init(0),

    pub fn init(request_allocator: std.mem.Allocator) QueryAsyncState {
        return .{ .request_allocator = request_allocator };
    }

    pub fn addInflightRef(self: *QueryAsyncState) void {
        _ = self.async_refs.fetchAdd(1, .acq_rel);
    }

    pub fn releaseInflightRef(self: *QueryAsyncState) void {
        _ = self.async_refs.fetchSub(1, .acq_rel);
    }
};

pub const QueryContext = struct {
    dispatcher: *query_mod.Dispatcher,
    listener_name: []const u8,
    peer_addr: dns_resolve.Address,
    async_state: *QueryAsyncState,

    pub fn init(
        dispatcher: *query_mod.Dispatcher,
        listener_name: []const u8,
        peer_addr: dns_resolve.Address,
        async_state: *QueryAsyncState,
    ) QueryContext {
        return .{
            .dispatcher = dispatcher,
            .listener_name = listener_name,
            .peer_addr = peer_addr,
            .async_state = async_state,
        };
    }
};
