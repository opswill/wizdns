// HTTP/2 connection stream ownership over listener-wide stable storage.

const std = @import("std");
const platform = @import("../../../platform/mod.zig");
const TLSSession = @import("../../../transport/tls/context.zig").TLSSession;
const query_context = @import("query_context.zig");
const StreamStorage = @import("stream_storage.zig").Storage;
const stream_state = @import("stream_state.zig");

const nghttp2 = platform.bindings.http2;
const dns_resolve = platform.compat.dns_resolve;
const QueryContext = query_context.QueryContext;
const StreamState = stream_state.StreamState;

pub const ConnContext = struct {
    allocator: std.mem.Allocator,
    owner_conn: *anyopaque,
    tls_session: *TLSSession,
    peer_addr: dns_resolve.Address,
    query_ctx: *QueryContext,
    storage: *StreamStorage,
    active_streams: @import("../../../runtime/intrusive_list.zig").List(StreamState, "active_link") = .{},

    pub fn init(
        storage: *StreamStorage,
        owner_conn: *anyopaque,
        tls_session: *TLSSession,
        peer_addr: dns_resolve.Address,
        query_ctx: *QueryContext,
    ) ConnContext {
        return .{
            .allocator = storage.allocator,
            .owner_conn = owner_conn,
            .tls_session = tls_session,
            .peer_addr = peer_addr,
            .query_ctx = query_ctx,
            .storage = storage,
        };
    }

    pub fn deinit(self: *ConnContext) void {
        while (self.active_streams.pop()) |state| self.storage.release(state);
    }

    pub fn createStream(self: *ConnContext, stream_id: i32) !*StreamState {
        const state = try self.storage.acquire(stream_id);
        state.owner_conn = self.owner_conn;
        self.active_streams.push(state);
        return state;
    }

    pub fn closeStreamState(self: *ConnContext, state: *StreamState) void {
        if (state.inflight_query) {
            state.cancelQuery();
            state.close_pending = true;
            return;
        }
        destroyStream(self, state);
    }
};

pub fn getStreamState(session: ?*nghttp2.nghttp2_session, stream_id: i32) *StreamState {
    return @ptrCast(@alignCast(nghttp2.nghttp2_session_get_stream_user_data(session, stream_id).?));
}

pub fn destroyStream(ctx: *ConnContext, state: *StreamState) void {
    ctx.active_streams.remove(state);
    ctx.storage.release(state);
}
