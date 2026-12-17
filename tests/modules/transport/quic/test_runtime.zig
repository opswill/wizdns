// Transport runtime tests.

const protocol_error = @import("wizdns").platform.bindings.protocol_error;
const std = @import("std");
const wizdns = @import("wizdns");

const quic_runtime = wizdns.internals.transport.quic.runtime;
const ngtcp2 = wizdns.platform.bindings.quic;

test "transport.quic.runtime: Retry token authenticates owner address version CID secret and expiry" {
    const address = wizdns.platform.compat.dns_resolve;
    const peer = address.initIp4(.{ 127, 0, 0, 1 }, 12345);
    const other_peer = address.initIp4(.{ 127, 0, 0, 1 }, 12346);
    const secret = @as([32]u8, @splat(0x42));
    const other_secret = @as([32]u8, @splat(0x43));
    var original: ngtcp2.ConnectionID = undefined;
    var retry_cid: ngtcp2.ConnectionID = undefined;
    ngtcp2.cid_init(&original, "original", 8);
    ngtcp2.cid_init(&retry_cid, "retrycid", 8);
    const now: u64 = 20 * std.time.ns_per_s;
    const version = ngtcp2.c.NGTCP2_PROTO_VER_V1;
    var buf: [quic_runtime.MAX_RETRY_TOKEN_BYTES]u8 = undefined;
    const len = try quic_runtime.generateRetryToken(&secret, 5, &buf, &peer.storage, peer.len, version, retry_cid, original, now);
    const token = buf[0..len];
    const result = try quic_runtime.verifyRetryToken(&secret, 8, token, &peer.storage, peer.len, version, retry_cid, now);
    try std.testing.expectEqual(original.datalen, result.original_dcid.datalen);
    try std.testing.expectEqualSlices(u8, original.data[0..original.datalen], result.original_dcid.data[0..result.original_dcid.datalen]);
    try std.testing.expectError(error.InvalidRetryToken, quic_runtime.verifyRetryToken(&secret, 8, token, &other_peer.storage, other_peer.len, version, retry_cid, now));
    try std.testing.expectError(error.InvalidRetryToken, quic_runtime.verifyRetryToken(&other_secret, 8, token, &peer.storage, peer.len, version, retry_cid, now));
    try std.testing.expectError(error.InvalidRetryToken, quic_runtime.verifyRetryToken(&secret, 8, token, &peer.storage, peer.len, version + 1, retry_cid, now));
    try std.testing.expectError(error.InvalidRetryToken, quic_runtime.verifyRetryToken(&secret, 8, token, &peer.storage, peer.len, version, original, now));
    try std.testing.expectError(error.InvalidRetryToken, quic_runtime.verifyRetryToken(&secret, 8, token, &peer.storage, peer.len, version, retry_cid, now + quic_runtime.RETRY_TOKEN_LIFETIME_NS + 1));
    try std.testing.expectEqual(5, result.owner);
    try std.testing.expect(result.token.ptr == token.ptr and result.token.len == token.len);
    try std.testing.expectError(error.InvalidRetryToken, quic_runtime.verifyRetryToken(&secret, 5, token, &peer.storage, peer.len, version, retry_cid, now));
    for (0..4) |prefix_length| try std.testing.expectError(error.InvalidRetryToken, quic_runtime.verifyRetryToken(&secret, 8, token[0..prefix_length], &peer.storage, peer.len, version, retry_cid, now));
    token[3] ^= 1;
    try std.testing.expectError(error.InvalidRetryToken, quic_runtime.verifyRetryToken(&secret, 8, token, &peer.storage, peer.len, version, retry_cid, now));
    token[3] ^= 1;
    token[len - 1] ^= 1;
    try std.testing.expectError(error.InvalidRetryToken, quic_runtime.verifyRetryToken(&secret, 8, token, &peer.storage, peer.len, version, retry_cid, now));
    try std.testing.expectError(error.InvalidRetryToken, quic_runtime.verifyRetryToken(&secret, 8, "random token", &peer.storage, peer.len, version, retry_cid, now));
}

test "transport.quic.runtime: cid keys preserve bytes and hash equality" {
    const data = [_]u8{ 1, 2, 3, 4, 5, 6, 7, 8 };
    var cid: ngtcp2.ConnectionID = undefined;
    ngtcp2.cid_init(&cid, &data, data.len);

    const key_a = quic_runtime.CidKey.fromCid(cid);
    const key_b = quic_runtime.CidKey.fromCid(cid);

    try std.testing.expectEqualSlices(u8, &data, key_a.slice());
    try std.testing.expectEqual(key_a.hash_value, quic_runtime.CidKeyContext.hash(.{}, key_a));
    try std.testing.expect(quic_runtime.CidKeyContext.eql(.{}, key_a, key_b));
}

test "transport.quic.runtime: cid key equality rejects same prefix with different length" {
    const data = [_]u8{ 9, 8, 7, 6 };
    var cid_short: ngtcp2.ConnectionID = undefined;
    var cid_long: ngtcp2.ConnectionID = undefined;
    ngtcp2.cid_init(&cid_short, &data, 3);
    ngtcp2.cid_init(&cid_long, &data, data.len);

    const short_key = quic_runtime.CidKey.fromCid(cid_short);
    const long_key = quic_runtime.CidKey.fromCid(cid_long);

    try std.testing.expect(!quic_runtime.CidKeyContext.eql(.{}, short_key, long_key));
}

test "transport.quic.runtime: ngtcp2StrError exposes binding error text" {
    const text = quic_runtime.ngtcp2StrError(ngtcp2.c.NGTCP2_ERR_NOBUF);
    try std.testing.expect(text.len != 0);
}

test "transport.quic.runtime: stream close distinguishes clean and explicit application errors" {
    const clean_code: u64 = 0x100;
    try std.testing.expectEqual(clean_code, quic_runtime.streamCloseAppErrorCode(0, 0, clean_code));
    try std.testing.expectEqual(@as(u64, 0), quic_runtime.streamCloseAppErrorCode(ngtcp2.c.NGTCP2_STREAM_CLOSE_FLAG_APP_ERROR_CODE_SET, 0, clean_code));
    try std.testing.expectEqual(@as(u64, 0x10c), quic_runtime.streamCloseAppErrorCode(ngtcp2.c.NGTCP2_STREAM_CLOSE_FLAG_APP_ERROR_CODE_SET, 0x10c, clean_code));
}

test "transport.quic.runtime: client expiry result closes idle and failed connections" {
    try quic_runtime.checkClientExpiryResult(0);
    try std.testing.expectError(error.ConnectionIdle, quic_runtime.checkClientExpiryResult(ngtcp2.c.NGTCP2_ERR_IDLE_CLOSE));
    try std.testing.expectError(error.QuicExpiryFailed, quic_runtime.checkClientExpiryResult(ngtcp2.c.NGTCP2_ERR_CALLBACK_FAILURE));
}

test "transport.quic.runtime: stream operation accepts success and missing stream only" {
    try quic_runtime.checkStreamOperationResult(0, .quic);
    try quic_runtime.checkStreamOperationResult(ngtcp2.c.NGTCP2_ERR_STREAM_NOT_FOUND, .quic);
    try std.testing.expectError(error.StreamOperationFailed, quic_runtime.checkStreamOperationResult(ngtcp2.c.NGTCP2_ERR_CALLBACK_FAILURE, .quic));
}

test "transport.quic.runtime: client read distinguishes accepted discarded and closed packets" {
    try std.testing.expect(try quic_runtime.checkClientReadResult(0));
    try std.testing.expect(!try quic_runtime.checkClientReadResult(ngtcp2.c.NGTCP2_ERR_DISCARD_PKT));
    try std.testing.expect(!try quic_runtime.checkClientReadResult(ngtcp2.c.NGTCP2_ERR_RETRY));
    try std.testing.expectError(error.ConnectionClosed, quic_runtime.checkClientReadResult(ngtcp2.c.NGTCP2_ERR_DRAINING));
    try std.testing.expectError(error.ConnectionClosed, quic_runtime.checkClientReadResult(ngtcp2.c.NGTCP2_ERR_CLOSING));
    try std.testing.expectError(error.ReadPacketFailed, quic_runtime.checkClientReadResult(ngtcp2.c.NGTCP2_ERR_CALLBACK_FAILURE));
}

test "transport.quic.runtime: native allocation failures retain local resource identity" {
    const http3 = @import("wizdns").platform.bindings.http3;
    try std.testing.expectEqual(error.OutOfMemory, protocol_error.fromCode(.http2, wizdns.platform.bindings.http2.NGHTTP2_ERR_NOMEM, error.ProtocolFailure));
    try std.testing.expectEqual(error.ProtocolFailure, protocol_error.fromCode(.http2, -123456, error.ProtocolFailure));
    inline for (.{ .quic, .http3 }) |protocol| {
        const nomem = if (protocol == .quic) ngtcp2.c.NGTCP2_ERR_NOMEM else http3.c.NGHTTP3_ERR_NOMEM;
        try std.testing.expectEqual(error.OutOfMemory, protocol_error.fromCode(protocol, nomem, error.ProtocolFailure));
        try std.testing.expectEqual(error.ProtocolFailure, protocol_error.fromCode(protocol, -123456, error.ProtocolFailure));
        try std.testing.expectError(error.OutOfMemory, quic_runtime.checkStreamOperationResult(nomem, protocol));
    }
    try std.testing.expectError(error.OutOfMemory, quic_runtime.checkClientReadResult(ngtcp2.c.NGTCP2_ERR_NOMEM));
    try std.testing.expectError(error.OutOfMemory, quic_runtime.checkClientExpiryResult(ngtcp2.c.NGTCP2_ERR_NOMEM));
    try quic_runtime.checkStreamOperationResult(0, .http3);
    try quic_runtime.checkStreamOperationResult(http3.c.NGHTTP3_ERR_STREAM_NOT_FOUND, .http3);
    try std.testing.expectError(error.StreamOperationFailed, quic_runtime.checkStreamOperationResult(http3.c.NGHTTP3_ERR_CALLBACK_FAILURE, .http3));
}

const NoMemory = struct {
    calls: usize = 0,

    fn malloc(_: usize, user_data: ?*anyopaque) callconv(.c) ?*anyopaque {
        const self: *@This() = @ptrCast(@alignCast(user_data.?));
        self.calls += 1;
        return null;
    }

    fn calloc(_: usize, _: usize, user_data: ?*anyopaque) callconv(.c) ?*anyopaque {
        return malloc(0, user_data);
    }

    fn realloc(_: ?*anyopaque, _: usize, user_data: ?*anyopaque) callconv(.c) ?*anyopaque {
        return malloc(0, user_data);
    }

    fn free(_: ?*anyopaque, _: ?*anyopaque) callconv(.c) void {}
};

test "transport.quic.runtime: real native connection allocation failures map to OutOfMemory" {
    const http3 = wizdns.platform.bindings.http3;
    var allocator: NoMemory = .{};
    const h3_mem: http3.c.nghttp3_mem = .{ .user_data = &allocator, .malloc = NoMemory.malloc, .calloc = NoMemory.calloc, .realloc = NoMemory.realloc, .free = NoMemory.free };
    var h3_settings: http3.ConnectionSettings = undefined;
    http3.settings_default(&h3_settings);
    const h3_callbacks = std.mem.zeroes(http3.ConnectionCallbacks);
    var h3_conn: ?*http3.Connection = null;
    const h3_rv = http3.conn_client_new(&h3_conn, &h3_callbacks, &h3_settings, &h3_mem, null);
    try std.testing.expectEqual(http3.c.NGHTTP3_ERR_NOMEM, h3_rv);
    try std.testing.expectEqual(error.OutOfMemory, protocol_error.fromCode(.http3, h3_rv, error.Nghttp3ConnectionFailed));
    try std.testing.expect(h3_conn == null);
    try std.testing.expect(allocator.calls > 0);

    allocator.calls = 0;
    const quic_mem: ngtcp2.c.ngtcp2_mem = .{ .user_data = &allocator, .malloc = NoMemory.malloc, .calloc = NoMemory.calloc, .realloc = NoMemory.realloc, .free = NoMemory.free };
    var settings: ngtcp2.Settings = undefined;
    ngtcp2.settings_default(&settings);
    var params: ngtcp2.TransportParams = undefined;
    ngtcp2.transport_params_default(&params);
    const callbacks = std.mem.zeroes(ngtcp2.Callbacks);
    var path: ngtcp2.PathStorage = undefined;
    ngtcp2.path_storage_zero(&path);
    var cid: ngtcp2.ConnectionID = undefined;
    ngtcp2.cid_init(&cid, "native-oom", 10);
    var conn: ?*ngtcp2.Connection = null;
    const rv = ngtcp2.conn_client_new(&conn, &cid, &cid, &path.path, ngtcp2.c.NGTCP2_PROTO_VER_V1, &callbacks, &settings, &params, &quic_mem, null);
    try std.testing.expectEqual(ngtcp2.c.NGTCP2_ERR_NOMEM, rv);
    try std.testing.expectEqual(error.OutOfMemory, protocol_error.fromCode(.quic, rv, error.NgtcpConnectionFailed));
    try std.testing.expect(conn == null);
    try std.testing.expect(allocator.calls > 0);
}
