// runtime/listener/stream_vtable_runtime.zig - Stream connection vtable lifecycle and poll dispatch

const logger = @import("../../observability/logger.zig");
const platform = @import("../../platform/mod.zig");
const stream_connection = @import("stream_connection.zig");
const stream_poller = @import("stream_poller.zig");

const compat_poll = platform.compat.poll;

fn hasInterest(interest: stream_connection.PollInterest) bool {
    return interest.hasAny();
}

fn isTrackedVTableConnectionPtr(poller: anytype, conn_ptr: *const anyopaque) bool {
    return stream_poller.hasLiveConnPointer(poller, conn_ptr);
}

fn isTrackedVTableConnection(poller: anytype, conn: anytype) bool {
    return isTrackedVTableConnectionPtr(poller, @ptrCast(conn));
}

pub fn appendVTableConnection(
    comptime ConnectionType: type,
    poller: anytype,
    vtable: stream_connection.StreamConnectionVTable,
    ctx: *anyopaque,
    conn: *ConnectionType,
) !void {
    const state = vtable.current_state(ctx, @ptrCast(conn));
    try stream_poller.appendActiveConnection(
        poller,
        conn,
        state.socket_fd,
        !state.closed and hasInterest(state.interest),
        state.interest.toPollEvents(),
    );
    errdefer {
        stream_poller.removePollSlot(poller, conn);
        stream_poller.removeActiveConnection(poller, conn);
    }
    try trackVTableDeadlineHint(poller, conn, state);
}

pub fn refreshVTablePollRegistration(
    comptime ConnectionType: type,
    poller: anytype,
    vtable: stream_connection.StreamConnectionVTable,
    ctx: *anyopaque,
    conn: *ConnectionType,
) !void {
    const state = vtable.current_state(ctx, @ptrCast(conn));
    try stream_poller.updatePollRegistration(
        poller,
        conn,
        state.socket_fd,
        !state.closed and hasInterest(state.interest),
        state.interest.toPollEvents(),
    );
    try trackVTableDeadlineHint(poller, conn, state);
}

pub fn finalizeVTableConnection(
    comptime ConnectionType: type,
    poller: anytype,
    vtable: stream_connection.StreamConnectionVTable,
    ctx: *anyopaque,
    conn: *ConnectionType,
) void {
    const state = vtable.current_state(ctx, @ptrCast(conn));
    if (!state.closed) return;
    if (!vtable.is_fully_drained(ctx, @ptrCast(conn))) return;
    if (conn.reaped.swap(true, .acq_rel)) return;

    removeVTableDeadlineHint(poller, conn);

    // 连接可能在 drive_readable/drive_writable 内部直接进入 closed 状态。
    // 这条路径不会先经过 closeVTableConnection，因此 finalize 时必须主动摘掉 poll 槽位，
    // 否则下一轮 poll 会对已销毁对象继续回调 current_state，触发悬空指针崩溃。
    stream_poller.removePollSlot(poller, conn);
    stream_poller.removeActiveConnection(poller, conn);
    if (@hasField(@TypeOf(poller.*), "closing_wait")) {
        if (conn.closing_listed) {
            poller.closing_wait.remove(conn);
            conn.closing_listed = false;
        }
    }
    vtable.deinit(ctx, @ptrCast(conn));
}

pub fn closeVTableConnection(
    comptime ConnectionType: type,
    poller: anytype,
    scope: []const u8,
    protocol_label: []const u8,
    vtable: stream_connection.StreamConnectionVTable,
    ctx: *anyopaque,
    conn: *ConnectionType,
    reason: stream_connection.StreamCloseReason,
    reason_label: []const u8,
) void {
    const state = vtable.current_state(ctx, @ptrCast(conn));
    if (state.closed) return;

    logger.debug(scope, "连接关闭: protocol={s} poller={d} reason={s}", .{ protocol_label, poller.poller_id, reason_label });
    removeVTableDeadlineHint(poller, conn);
    stream_poller.removePollSlot(poller, conn);
    vtable.start_close(ctx, @ptrCast(conn), reason);
    finalizeVTableConnection(ConnectionType, poller, vtable, ctx, conn);
}

pub fn closeAllOpenVTableConnections(
    comptime ConnectionType: type,
    poller: anytype,
    scope: []const u8,
    protocol_label: []const u8,
    vtable: stream_connection.StreamConnectionVTable,
    ctx: *anyopaque,
    reason: stream_connection.StreamCloseReason,
    reason_label: []const u8,
) void {
    var previous = poller.all_conns.tail;
    while (previous) |conn| {
        previous = conn.all_link.prev;
        const state = vtable.current_state(ctx, @ptrCast(conn));
        if (!state.closed) {
            closeVTableConnection(ConnectionType, poller, scope, protocol_label, vtable, ctx, conn, reason, reason_label);
        }
    }
}

fn trackVTableDeadlineHint(
    poller: anytype,
    conn: anytype,
    state: stream_connection.StreamConnectionState,
) !void {
    const slot = conn.slot_index orelse return;
    try poller.event_backend.setDeadline(slot, if (state.closed) null else state.deadline_ns);
}

fn removeVTableDeadlineHint(poller: anytype, conn: anytype) void {
    const slot = conn.slot_index orelse return;
    poller.event_backend.setDeadline(slot, null) catch platform.compat.process.terminateFailure();
}

pub fn expireVTableDeadlines(
    comptime ConnectionType: type,
    poller: anytype,
    scope: []const u8,
    protocol_label: []const u8,
    vtable: stream_connection.StreamConnectionVTable,
    ctx: *anyopaque,
    now_ns: u64,
    timeout_reason_fn: *const fn (*ConnectionType) stream_connection.StreamCloseReason,
    timeout_reason_label_fn: *const fn (*ConnectionType) []const u8,
) void {
    while (poller.event_backend.nextExpired()) |slot| {
        const conn = poller.event_backend.connection(ConnectionType, slot) orelse continue;
        const state = vtable.current_state(ctx, @ptrCast(conn));
        if (state.closed) continue;
        const deadline_ns = state.deadline_ns orelse continue;
        if (deadline_ns > now_ns) {
            // Re-arm the refreshed deadline because nextExpired() cleared the owner's cached hint.
            trackVTableDeadlineHint(poller, conn, state) catch {
                closeVTableConnection(ConnectionType, poller, scope, protocol_label, vtable, ctx, conn, .internal_error, "更新超时定时器失败");
            };
            continue;
        }

        closeVTableConnection(
            ConnectionType,
            poller,
            scope,
            protocol_label,
            vtable,
            ctx,
            conn,
            timeout_reason_fn(conn),
            timeout_reason_label_fn(conn),
        );
    }
}

pub fn handleVTablePollEvent(
    comptime ConnectionType: type,
    poller: anytype,
    scope: []const u8,
    protocol_label: []const u8,
    vtable: stream_connection.StreamConnectionVTable,
    ctx: *anyopaque,
    conn: *ConnectionType,
    revents: i16,
    drive_error_reason_fn: *const fn (anyerror) stream_connection.StreamCloseReason,
) void {
    var state = vtable.current_state(ctx, @ptrCast(conn));
    if (state.closed) return;

    const err_mask: i16 = @intCast(compat_poll.POLL.ERR | compat_poll.POLL.NVAL);
    if ((revents & err_mask) != 0) {
        closeVTableConnection(ConnectionType, poller, scope, protocol_label, vtable, ctx, conn, .internal_error, "poll 错误");
        return;
    }

    var driven = false;
    // Drain both directions on the same poll turn so writable connections cannot starve reads,
    // and buffered bytes arriving with peer half-close (POLL.IN | POLL.HUP) are consumed first.
    if (state.interest.read and (revents & @as(i16, @intCast(compat_poll.POLL.IN))) != 0) {
        vtable.drive_readable(ctx, @ptrCast(conn)) catch |err| {
            closeVTableConnection(ConnectionType, poller, scope, protocol_label, vtable, ctx, conn, drive_error_reason_fn(err), @errorName(err));
            return;
        };
        if (!isTrackedVTableConnection(poller, conn)) return;
        finalizeVTableConnection(ConnectionType, poller, vtable, ctx, conn);
        if (!isTrackedVTableConnection(poller, conn)) return;
        state = vtable.current_state(ctx, @ptrCast(conn));
        if (state.closed) return;
        driven = true;
    }

    if (state.interest.write and (revents & @as(i16, @intCast(compat_poll.POLL.OUT))) != 0) {
        vtable.drive_writable(ctx, @ptrCast(conn)) catch |err| {
            closeVTableConnection(ConnectionType, poller, scope, protocol_label, vtable, ctx, conn, drive_error_reason_fn(err), @errorName(err));
            return;
        };
        if (!isTrackedVTableConnection(poller, conn)) return;
        finalizeVTableConnection(ConnectionType, poller, vtable, ctx, conn);
        if (!isTrackedVTableConnection(poller, conn)) return;
        state = vtable.current_state(ctx, @ptrCast(conn));
        if (state.closed) return;
        driven = true;
    }

    if ((revents & @as(i16, @intCast(compat_poll.POLL.HUP))) != 0 and !driven) {
        closeVTableConnection(ConnectionType, poller, scope, protocol_label, vtable, ctx, conn, .peer_hup, "对端挂断");
        return;
    }

    // Publish the final state once; intermediate read/write transitions are owner-local.
    if (driven) refreshVTablePollRegistration(ConnectionType, poller, vtable, ctx, conn) catch {
        closeVTableConnection(ConnectionType, poller, scope, protocol_label, vtable, ctx, conn, .internal_error, "更新 poll 关注事件失败");
    };
}

pub fn handleAllVTablePollEvents(
    comptime ConnectionType: type,
    poller: anytype,
    scope: []const u8,
    protocol_label: []const u8,
    vtable: stream_connection.StreamConnectionVTable,
    ctx: *anyopaque,
    drive_error_reason_fn: *const fn (anyerror) stream_connection.StreamCloseReason,
) void {
    while (poller.event_backend.nextReady()) |event| {
        const conn = poller.event_backend.connection(ConnectionType, event.slot) orelse continue;
        handleVTablePollEvent(ConnectionType, poller, scope, protocol_label, vtable, ctx, conn, event.flags, drive_error_reason_fn);
    }
}
