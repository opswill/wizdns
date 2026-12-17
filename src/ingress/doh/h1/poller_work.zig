// HTTP/1.1 poller queue work dispatch.
const std = @import("std");

const compat = @import("../../../platform/compat/mod.zig");

pub fn processIncoming(
    loop: anytype,
    batch_size: usize,
    comptime init_fn: anytype,
    comptime append_fn: anytype,
    comptime close_fn: anytype,
) void {
    std.debug.assert(batch_size == 0 or loop.incoming_drain.capacity != 0);
    loop.incoming_drain.items.len = loop.incoming.drainTo(loop.incoming_drain.allocatedSlice()[0..@min(batch_size, loop.incoming_drain.capacity)]);

    for (loop.incoming_drain.items) |job| {
        const conn = init_fn(loop, job) catch continue;
        append_fn(loop, conn) catch {
            close_fn(conn);
            continue;
        };
    }
}

pub fn processResults(
    loop: anytype,
    batch_size: usize,
    comptime apply_result_fn: anytype,
    comptime finalize_fn: anytype,
) void {
    std.debug.assert(batch_size == 0 or loop.result_drain.capacity != 0);
    loop.result_drain.items.len = loop.results.drainTo(loop.result_drain.allocatedSlice()[0..@min(batch_size, loop.result_drain.capacity)]);
    for (loop.result_drain.items) |message| {
        switch (message.payload) {
            .terminal => |res| {
                apply_result_fn(loop, res.conn, res);
                if (loop.connections_index.contains(res.conn)) finalize_fn(loop, res.conn);
            },
            .submit, .cancel => unreachable,
        }
        loop.results.release(message.ticket) catch compat.process.terminateFailure();
    }
}

pub fn deferReady(loop: anytype, conn: anytype, io: anytype) void {
    if (conn.slot_index == null) return;
    conn.deferred_io = io;
    if (conn.deferred_state != .none) return;
    loop.deferred.push(conn);
    conn.deferred_state = .queued;
}

pub fn cancelDeferred(loop: anytype, conn: anytype) void {
    switch (conn.deferred_state) {
        .none => {},
        .queued => loop.deferred.remove(conn),
        .batch => loop.deferred_batch.remove(conn),
    }
    conn.deferred_state = .none;
    conn.deferred_io = null;
}

pub fn processDeferred(
    loop: anytype,
    batch_size: usize,
    comptime drive_fn: anytype,
    comptime finalize_fn: anytype,
) void {
    std.debug.assert(loop.deferred_batch.len == 0);
    const count = @min(batch_size, loop.deferred.len);
    for (0..count) |_| {
        const conn = loop.deferred.pop().?;
        conn.deferred_state = .batch;
        loop.deferred_batch.push(conn);
    }
    // Newly scheduled work stays outside this batch, even if callbacks close other queued connections.
    while (loop.deferred_batch.pop()) |conn| {
        conn.deferred_state = .none;
        if (conn.closed.load(.acquire)) {
            finalize_fn(loop, conn);
            continue;
        }
        drive_fn(loop, conn);
        if (loop.connections_index.contains(conn)) finalize_fn(loop, conn);
    }
}
