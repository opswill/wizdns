// Protocol storage counts stable stream records once across response delivery and transport retirement.
const std = @import("std");
const wizdns = @import("wizdns");
const dns = wizdns.internals.outbound.dns_client;
const Protocol = @FieldType(dns.protocol.ProtocolConfig, "protocol");

fn verifyCapacity(comptime protocol: Protocol) !void {
    const a = std.testing.allocator;
    const Client = switch (protocol) {
        .doh2 => dns.doh2_client.DohClient,
        .doh3 => dns.doh3_client.Doh3Client,
        .doq => dns.doq_client.DoqClient,
        else => unreachable,
    };
    const Context = struct {
        pub const StreamContext = Client.AsyncHandle;
        pub const AsyncPollResult = Client.AsyncPollResult;
        pub const ReadyResult = Client.ReadyResult;
        pub const pooled_response_buffer_retain_limit_bytes = 4096;
        pub const pooled_request_buffer_retain_limit_bytes = 4096;
    };
    const State = switch (protocol) {
        .doh2 => dns.doh2_stream_state.Handler(Context),
        .doh3 => dns.doh3_stream_state.Handler(Context),
        .doq => dns.doq_stream_state.Handler(Context),
        else => unreachable,
    };
    var client = try Client.init(std.testing.io, a, .{
        .protocol = protocol,
        .address = "127.0.0.1",
        .port = 443,
        .tls_config = .{ .insecure_skip_verify = true },
        .request_capacity = 2,
    });
    defer client.deinit();
    const first = try State.acquire(&client);
    if (protocol == .doh2) try first.prepare(a, &.{ 0x12, 0x34 }, 1000, 0x1234, 4096) else if (protocol == .doh3) try first.prepare(client.authority, client.path, &.{ 0x12, 0x34 }, 0x1234, 1000) else try first.prepare(&.{ 0x12, 0x34 }, 1000);
    if (protocol != .doq) first.http_status = 200;
    first.response_complete = true;
    first.reaped = true;
    try first.response_data.appendSlice(a, &.{ 0, 0, 0x81, 0x80 });
    client.ready_streams.push(first);
    if (protocol != .doh2) {
        // A ready QUIC response still has borrowed request storage on its active stream.
        first.stream_id = 0;
        first.active = true;
        client.active_streams.push(first);
        if (protocol == .doh3) client.objects.bindObject(&client, 0, first);
    }
    try std.testing.expectEqual(1, client.leased_streams);
    const second = try client.submitAsync(&.{ 0x12, 0x35 }, std.math.maxInt(u64));
    try std.testing.expect(second != first);
    try std.testing.expectEqual(2, client.leased_streams);
    try std.testing.expectError(error.UpstreamBusy, client.submitAsync(&.{ 0x12, 0x36 }, std.math.maxInt(u64)));
    const ready = (try client.takeReadyResult(a)).?;
    a.free(ready.result.ready);
    if (protocol == .doh2) {
        try std.testing.expectEqual(1, client.leased_streams);
    } else {
        try std.testing.expect(first.response_consumed);
        try std.testing.expectEqual(2, client.leased_streams);
        try std.testing.expectError(error.UpstreamBusy, client.submitAsync(&.{ 0x12, 0x36 }, std.math.maxInt(u64)));
        first.stream_closed = true;
        client.noteStreamChanged(first);
        const Flow = if (protocol == .doh3) dns.doh3_stream_flow.Handler(Client) else dns.doq_stream_flow.Handler(Client);
        _ = try Flow.processChangedStreams(&client);
        try std.testing.expectEqual(1, client.leased_streams);
    }
    _ = try client.submitAsync(&.{ 0x12, 0x36 }, std.math.maxInt(u64));
    try std.testing.expectEqual(2, client.leased_streams);
}

test "outbound stream capacity: response delivery and retained active indexes count one stable record" {
    inline for (.{ Protocol.doh2, Protocol.doh3, Protocol.doq }) |protocol| try verifyCapacity(protocol);
}
