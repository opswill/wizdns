// Shared listener stream pools release maximum fragmented payloads across owner reuse.
const std = @import("std");
const wizdns = @import("wizdns");
const ti = wizdns.internals;
const H2 = ti.ingress.doh.h2_stream_state.StreamState;
const H3 = ti.ingress.doh.h3_stream_state.StreamState;
const Doq = ti.ingress.doq.stream.StreamState;
const Body = wizdns.runtime.response_body.ResponseBody;
const framing = wizdns.wire.dns.framing;
const quic_streams = ti.runtime.listener.quic_streams;

fn payloadReuse(comptime State: type) !void {
    const is_h2 = State == H2;
    const Storage = if (is_h2) ti.ingress.doh.h2_stream_storage.Storage else quic_streams.Storage(State);
    const Owner = if (is_h2) ti.ingress.doh.h2_context.ConnContext else quic_streams.Index(State);
    const capacity = 6;
    var failing = std.testing.FailingAllocator.init(std.testing.allocator, .{});
    const allocator = failing.allocator();
    var storage = try Storage.init(allocator, capacity);
    defer storage.deinit();
    const baseline = failing.allocated_bytes - failing.freed_bytes;
    var tokens: [4]u8 = @splat(0);
    var owners: [4]Owner = undefined;
    var next_ids: [4]usize = @splat(0);
    for (&owners, &tokens) |*owner, *token| {
        owner.* = if (is_h2)
            Owner.init(&storage, token, undefined, wizdns.platform.compat.dns_resolve.initIp4(.{ 127, 0, 0, 1 }, 1), undefined)
        else
            Owner.init(&storage);
    }
    defer for (&owners) |*owner| owner.deinit();
    var request: [framing.MAX_FRAMED_MESSAGE_BYTES]u8 = @splat('q');
    try framing.writeLengthPrefix(request[0..2], framing.MAX_PAYLOAD_BYTES);
    const payload = if (State == Doq) request[0..] else request[2..];

    for (0..3) |round| {
        failing.fail_index = std.math.maxInt(usize);
        failing.resize_fail_index = std.math.maxInt(usize);
        var records: [capacity]*State = undefined;
        var ownership: [capacity]usize = undefined;
        var bytes: [capacity]usize = undefined;
        var expected_bytes = baseline;
        for (&records, &ownership, &bytes, 0..) |*record, *owner_index, *retained, i| {
            owner_index.* = if (round == 0) 0 else i % owners.len;
            const owner = &owners[owner_index.*];
            const sequence = next_ids[owner_index.*];
            next_ids[owner_index.*] += 1;
            const id = if (is_h2) sequence * 2 + 1 else sequence * 4;
            const state = if (is_h2) try owner.createStream(@intCast(id)) else try owner.acquire(owner, @intCast(id));
            record.* = state;
            if (State != Doq) {
                try state.applyHeader(":method", "POST");
                try state.applyHeader(":path", "/dns-query");
                try state.applyHeader("content-type", "application/dns-message");
            }
            var offset: usize = 0;
            while (offset < payload.len) {
                const end = @min(offset + 997, payload.len);
                if (State == Doq) try state.in_buf.appendSlice(allocator, payload[offset..end]) else try state.appendBody(payload[offset..end]);
                offset = end;
            }
            const received = if (State == Doq) state.in_buf.items else state.bodySlice();
            try std.testing.expectEqualSlices(u8, payload, received);
            const request_capacity = if (State == Doq) state.in_buf.capacity else state.body_heap.capacity;
            try std.testing.expect(request_capacity <= std.ArrayList(u8).growCapacity(payload.len));
            var body = Body.allocatorOwned(allocator, try allocator.dupe(u8, request[2..]));
            defer body.deinit();
            if (State == Doq) {
                try state.setResponseBody(&body);
            } else if (is_h2) {
                state.response = ti.ingress.doh.h2_response_state.ResponseState.init(200, Body.moveFrom(&body));
            } else {
                state.resp_body = Body.moveFrom(&body);
                state.resp_ready = true;
            }
            retained.* = request_capacity + framing.MAX_PAYLOAD_BYTES;
            expected_bytes += retained.*;
        }
        try std.testing.expectEqual(capacity, storage.snapshot().used);
        try std.testing.expectEqual(expected_bytes, failing.allocated_bytes - failing.freed_bytes);
        failing.fail_index = failing.alloc_index;
        failing.resize_fail_index = failing.resize_index;
        if (is_h2) {
            try std.testing.expectError(error.CapacityExceeded, storage.acquire(999));
        } else {
            try std.testing.expectError(error.CapacityExceeded, storage.acquire(&storage, 999 * 4));
        }
        for (records, ownership, bytes, 0..) |state, owner_index, retained, i| {
            const owner = &owners[owner_index];
            if (is_h2) ti.ingress.doh.h2_context.destroyStream(owner, state) else storage.release(owner.remove(state.stream_id).?);
            expected_bytes -= retained;
            try std.testing.expectEqual(capacity - i - 1, storage.snapshot().used);
            try std.testing.expectEqual(expected_bytes, failing.allocated_bytes - failing.freed_bytes);
        }
        try std.testing.expectEqual(baseline, failing.allocated_bytes - failing.freed_bytes);
        try std.testing.expect(!failing.has_induced_failure);
    }
}

test "listener stream payloads: full shared pools release fragmented maximum requests and responses across owners" {
    inline for (.{ H2, H3, Doq }) |State| try payloadReuse(State);
}
