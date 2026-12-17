// runtime/listener/stream_poller.zig - stream 连接事件轮询与任务驱动

const logger = @import("../../observability/logger.zig");
const platform = @import("../../platform/mod.zig");

const stream_owner = @import("stream_owner.zig");
const compat_socket = platform.compat.socket;

pub fn appendActiveConnection(poller: anytype, conn: anytype, fd: compat_socket.socket_t, has_interest: bool, events: i16) !void {
    try poller.connections_index.add(conn);
    errdefer _ = poller.connections_index.remove(conn);
    poller.all_conns.push(conn);
    errdefer poller.all_conns.remove(conn);
    try updatePollRegistration(poller, conn, fd, has_interest, events);
}

pub fn removeActiveConnection(poller: anytype, conn: anytype) void {
    if (!poller.connections_index.remove(conn)) return;
    poller.all_conns.remove(conn);
}

pub fn updatePollRegistration(poller: anytype, conn: anytype, fd: compat_socket.socket_t, has_interest: bool, requested_events: i16) !void {
    const events = if (has_interest) requested_events else 0;
    if (conn.slot_index) |slot_index| {
        try poller.event_backend.modify(fd, slot_index, events);
        return;
    }

    const slot_index = try poller.event_backend.adopt(fd, conn);
    conn.socket_owned = false;
    errdefer poller.event_backend.unregister(slot_index);
    try poller.event_backend.modify(fd, slot_index, events);
    conn.slot_index = slot_index;
}

pub fn removePollSlot(poller: anytype, conn: anytype) void {
    const slot_index = conn.slot_index orelse return;
    conn.slot_index = null;
    poller.event_backend.unregister(slot_index);
}

pub fn stopPoller(poller: anytype, comptime drain_incoming_fn: anytype) void {
    poller.stopping.store(true, .seq_cst);
    poller.wakeup.trigger();
    if (poller.thread) |t| t.join();
    poller.thread = null;

    drain_incoming_fn(&poller.incoming);
    poller.incoming.deinit();
    if (@hasField(@TypeOf(poller.*), "results")) {
        poller.results.deinit();
    }
    poller.incoming_drain.deinit(poller.allocator);
    if (@hasField(@TypeOf(poller.*), "result_drain")) {
        poller.result_drain.deinit(poller.allocator);
    }
    poller.event_backend.deinit();
}

pub fn waitForEvents(poller: anytype, timeout_ms: i32) !stream_owner.Batch {
    return poller.event_backend.wait(timeout_ms);
}

pub fn hasLiveConnPointer(poller: anytype, conn_ptr: *const anyopaque) bool {
    return poller.connections_index.contains(conn_ptr);
}

pub fn finalizeClosedConnection(poller: anytype, conn: anytype, comptime destroy_conn_fn: anytype) void {
    if (!conn.closed.load(.acquire)) return;
    if (conn.query_refs.load(.acquire) != 0) return;
    if (conn.reaped.swap(true, .acq_rel)) return;

    removeActiveConnection(poller, conn);
    destroy_conn_fn(conn);
}

pub fn closeConnection(
    poller: anytype,
    conn: anytype,
    scope: []const u8,
    protocol_name: []const u8,
    reason: []const u8,
    comptime transport_close_fn: anytype,
    comptime finalize_fn: anytype,
) void {
    if (conn.closed.swap(true, .acq_rel)) return;

    logger.debug(scope, "连接关闭: protocol={s} poller={d} reason={s}", .{ protocol_name, poller.poller_id, reason });
    removePollSlot(poller, conn);
    transport_close_fn(conn);
    conn.deadline_ns = null;

    if (conn.response_owner) |owner| owner.destroy();
    conn.response_owner = null;
    conn.response_body = &[_]u8{};
    conn.response_body_off = 0;
    conn.response_prefix_off = 0;

    if (conn.query_buf) |buf| {
        conn.allocator.free(buf);
        conn.query_buf = null;
    }

    finalize_fn(poller, conn);
}
