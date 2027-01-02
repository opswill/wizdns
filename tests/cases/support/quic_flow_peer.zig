// Test QUIC peer owns stream buffers and controls advertised receive credit.
const std = @import("std");
const wizdns = @import("wizdns");
const compat = wizdns.platform.compat;
const q = wizdns.platform.bindings.quic;
const ssl = wizdns.platform.bindings.ssl;
const tls = wizdns.internals.outbound.dns_client.quic_tls;
const SessionCache = wizdns.internals.transport.tls.context.ClientSessionCache;
const udp = wizdns.internals.outbound.dns_client.quic_udp_channel;
const io = wizdns.internals.outbound.dns_client.doq_io;
const h3 = wizdns.platform.bindings.http3;
const h3io = wizdns.internals.outbound.dns_client.doh3_io;
const quic = wizdns.internals.transport.quic.runtime;

pub const Protocol = enum { doq, h3, raw_h3 };

// Incomplete HEADERS reserves a 256-byte name and 65536-byte value before any application field is emitted.
pub const partial_headers = [_]u8{ 1, 0x80, 2, 0, 0, 0, 0, 0x27, 0xf9, 1 } ++ @as([256]u8, @splat('a')) ++ [_]u8{ 0x7f, 0x81, 0xff, 3 };

pub const Trace = struct {
    received_stream_bytes: u64 = 0,
    max_data_sent: u64 = 0,
    stream_id: i64 = -1,
    first_packet: ?i64 = null,
    last_packet: ?i64 = null,
    repeated_frames: usize = 0,
    failure: ?anyerror = null,
    fin_streams: ?[]Stream = null,
    coalesced_fin: bool = false,

    fn observe(self: *@This(), bytes: []const u8) !void {
        var parsed = try std.json.parseFromSlice(std.json.Value, std.testing.allocator, std.mem.trim(u8, bytes, "\x1e\n"), .{});
        defer parsed.deinit();
        const name = parsed.value.object.get("name") orelse return;
        const sent = std.mem.eql(u8, name.string, "quic:packet_sent") or std.mem.eql(u8, name.string, "transport:packet_sent");
        if (!sent and !std.mem.eql(u8, name.string, "quic:packet_received") and !std.mem.eql(u8, name.string, "transport:packet_received")) return;
        const data = parsed.value.object.get("data").?.object;
        const frames = data.get("frames") orelse return;
        if (sent) {
            for (frames.array.items) |frame| {
                const fields = frame.object;
                if (std.mem.eql(u8, fields.get("frame_type").?.string, "max_data")) self.max_data_sent = @max(self.max_data_sent, @as(u64, @intCast(fields.get("maximum").?.integer)));
            }
            return;
        }
        const packet = data.get("header").?.object.get("packet_number").?.integer;
        if (self.fin_streams) |streams| {
            var first: ?i64 = null;
            for (frames.array.items) |frame| {
                const fields = frame.object;
                if (!std.mem.eql(u8, fields.get("frame_type").?.string, "stream")) continue;
                const fin = fields.get("fin") orelse continue;
                if (!fin.bool) continue;
                const id = fields.get("stream_id").?.integer;
                for (streams) |*stream| {
                    if (stream.stream_id != id or stream.first_fin_packet != null) continue;
                    stream.first_fin_packet = packet;
                    if (first) |previous| {
                        if (previous != id) self.coalesced_fin = true;
                    } else first = id;
                    break;
                }
            }
        }
        for (frames.array.items) |frame| {
            const fields = frame.object;
            if (!std.mem.eql(u8, fields.get("frame_type").?.string, "stream")) continue;
            const length = if (fields.get("raw")) |raw|
                raw.object.get("length").?.integer
            else
                fields.get("length").?.integer;
            if (fields.get("stream_id").?.integer != self.stream_id or fields.get("offset").?.integer != 0 or length != 8) continue;
            if (self.first_packet == null) self.first_packet = packet else if (packet != self.first_packet and packet != self.last_packet) self.repeated_frames += 1;
            self.last_packet = packet;
            break;
        }
    }
};

pub const Stream = struct {
    stream_id: i64 = -1,
    request_data: []const u8 = &.{},
    request_offset: usize = 0,
    bytes: [65535]u8 = undefined,
    len: usize = 0,
    wire_len: usize = 0,
    status: u16 = 0,
    fin: bool = false,
    closes: usize = 0,
    acknowledged_bytes: u64 = 0,
    first_fin_packet: ?i64 = null,
};
pub const Peer = struct {
    callback_error: ?anyerror = null,
    trace: ?*Trace = null,
    conn: ?*q.Connection = null,
    http: ?*h3.Connection = null,
    ssl_ctx: *ssl.SSL_CTX,
    ssl_handle: *ssl.SSL,
    socket: compat.socket.socket_t,
    proxy_assoc: @FieldType(udp.Channel, "proxy_assoc") = null,
    local: compat.dns_resolve.Address,
    remote: compat.dns_resolve.Address,
    path_storage: q.PathStorage = undefined,
    ref: q.c.ngtcp2_crypto_conn_ref = undefined,
    pending_packet: udp.PendingPacket = .{},
    io_turn: udp.IoTurn = .{},

    pub fn init(remote: compat.dns_resolve.Address, protocol: Protocol, restricted_credit: bool, cache: ?*SessionCache, trace: ?*Trace) !*Peer {
        const http3 = protocol != .doq;
        const allocator = std.testing.allocator;
        const self = try allocator.create(Peer);
        errdefer allocator.destroy(self);
        var channel = try udp.open(allocator, remote, null, null, 3000);
        errdefer channel.deinit();
        const ssl_ctx = try tls.initClientSslCtx(allocator, .{ .insecure_skip_verify = true }, if (http3) "\x02h3" else "\x03doq");
        errdefer ssl.SSL_CTX_free(ssl_ctx);
        if (cache) |sessions| sessions.attach(ssl_ctx);
        const ssl_handle = try tls.initClientSsl(allocator, ssl_ctx, .{ .insecure_skip_verify = true }, "localhost");
        errdefer ssl.SSL_free(ssl_handle);
        if (cache) |sessions| sessions.applyTo(ssl_handle);
        self.* = .{ .trace = trace, .ssl_ctx = ssl_ctx, .ssl_handle = ssl_handle, .socket = channel.socket, .local = channel.local_addr, .remote = remote };
        q.path_storage_zero(&self.path_storage);
        q.path_storage_init(&self.path_storage, @ptrCast(self.local.sockaddrConst()), @intCast(self.local.len), @ptrCast(self.remote.sockaddrConst()), @intCast(self.remote.len), null);
        self.ref = .{ .get_conn = cryptoConn, .user_data = self };
        if (ssl.SSL_set_app_data(ssl_handle, &self.ref) != 1) return error.SSLSetAppDataFailed;
        var callbacks: q.Callbacks = std.mem.zeroes(q.Callbacks);
        callbacks.client_initial = q.c.ngtcp2_crypto_client_initial_cb;
        callbacks.recv_crypto_data = q.c.ngtcp2_crypto_recv_crypto_data_cb;
        callbacks.encrypt = q.c.ngtcp2_crypto_encrypt_cb;
        callbacks.decrypt = q.c.ngtcp2_crypto_decrypt_cb;
        callbacks.hp_mask = q.c.ngtcp2_crypto_hp_mask_cb;
        callbacks.recv_stream_data = received;
        callbacks.stream_close = closed;
        callbacks.acked_stream_data_offset = acknowledged;
        callbacks.extend_max_stream_data = writable;
        callbacks.rand = quic.randCallback;
        callbacks.get_new_connection_id2 = newCid;
        callbacks.update_key = q.c.ngtcp2_crypto_update_key_cb;
        callbacks.recv_retry = q.c.ngtcp2_crypto_recv_retry_cb;
        callbacks.delete_crypto_aead_ctx = q.c.ngtcp2_crypto_delete_crypto_aead_ctx_cb;
        callbacks.delete_crypto_cipher_ctx = q.c.ngtcp2_crypto_delete_crypto_cipher_ctx_cb;
        callbacks.get_path_challenge_data2 = q.c.ngtcp2_crypto_get_path_challenge_data2_cb;
        callbacks.version_negotiation = q.c.ngtcp2_crypto_version_negotiation_cb;
        var settings: q.Settings = undefined;
        q.settings_default(&settings);
        settings.initial_ts = q.timestamp();
        if (trace != null) settings.qlog_write = qlog;
        var params: q.TransportParams = undefined;
        q.transport_params_default(&params);
        params.initial_max_stream_data_bidi_local = if (restricted_credit) 8 else 65535;
        params.initial_max_data = if (!restricted_credit) 262144 else if (http3) 65535 else 16;
        params.initial_max_stream_data_uni = if (http3) 65535 else 0;
        params.initial_max_streams_uni = if (http3) 3 else 0;
        params.initial_max_streams_bidi = 0;
        params.max_idle_timeout = 30 * std.time.ns_per_s;
        var random: [36]u8 = undefined;
        compat.random.bytes(&random);
        var scid: q.ConnectionID = undefined;
        var dcid: q.ConnectionID = undefined;
        _ = q.cid_init(&scid, random[0..18].ptr, 18);
        _ = q.cid_init(&dcid, random[18..].ptr, 18);
        if (q.conn_client_new(&self.conn, &dcid, &scid, &self.path_storage.path, q.c.NGTCP2_PROTO_VER_V1, &callbacks, &settings, &params, null, self) != 0) return error.QuicInitFailed;
        errdefer q.conn_del(self.conn.?);
        q.c.ngtcp2_conn_set_tls_native_handle(self.conn.?, ssl_handle);
        if (protocol == .h3) try self.initHttp();
        errdefer if (self.http) |http| h3.conn_del(http);
        const deadline = compat.time.monotonicNs() + 5 * std.time.ns_per_s;
        while (!q.conn_get_handshake_completed(self.conn.?)) try self.drive(deadline);
        if (self.http != null) {
            _ = self.io_turn.begin();
            var view = self.httpView();
            try h3io.setupHttp3(&view);
        }
        return self;
    }
    pub fn deinit(self: *Peer) void {
        q.conn_del(self.conn.?);
        if (self.http) |http| h3.conn_del(http);
        SessionCache.detach(self.ssl_ctx);
        ssl.SSL_free(self.ssl_handle);
        ssl.SSL_CTX_free(self.ssl_ctx);
        compat.socket.close(self.socket);
        std.testing.allocator.destroy(self);
    }
    pub fn submit(self: *Peer, stream: *Stream, request: []const u8) !void {
        if (q.conn_open_bidi_stream(self.conn.?, &stream.stream_id, stream) != 0) return error.OpenStreamFailed;
        try self.submitOpened(stream, request);
    }
    pub fn submitOpened(self: *Peer, stream: *Stream, request: []const u8) !void {
        if (self.http) |http| {
            var encoded: [512]u8 = undefined;
            const encoded_query = std.base64.url_safe_no_pad.Encoder.encode(&encoded, request);
            const path = try std.testing.allocator.print("/dns-query?dns={s}", .{encoded_query});
            defer std.testing.allocator.free(path);
            const headers = [_]h3.Nv{ h3.make_nv(":method", "GET", 0), h3.make_nv(":scheme", "https", 0), h3.make_nv(":authority", "localhost", 0), h3.make_nv(":path", path, 0) };
            if (h3.conn_submit_request(http, stream.stream_id, &headers, headers.len, null, stream) != 0) return error.HttpSubmitFailed;
            _ = self.io_turn.begin();
            return self.flush();
        }
        stream.request_data = request;
        const deadline = compat.time.monotonicNs() + 5 * std.time.ns_per_s;
        while (stream.request_offset < request.len) {
            _ = self.io_turn.begin();
            try io.sendStreamData(self, stream);
            if (stream.request_offset < request.len) try self.drive(deadline);
        }
    }
    pub fn submitPartial(self: *Peer, stream: *Stream, fragment: []const u8) !void {
        if (q.conn_open_bidi_stream(self.conn.?, &stream.stream_id, stream) != 0) return error.OpenStreamFailed;
        try self.writePartial(stream, fragment);
    }
    pub fn submitControl(self: *Peer, stream: *Stream, bytes: []const u8) !void {
        if (q.conn_open_uni_stream(self.conn.?, &stream.stream_id, stream) != 0) return error.OpenStreamFailed;
        try self.writePartial(stream, bytes);
    }
    pub fn writePartial(self: *Peer, stream: *Stream, fragment: []const u8) !void {
        stream.request_data = fragment;
        const deadline = compat.time.monotonicNs() + 5 * std.time.ns_per_s;
        var burst: usize = 0;
        while (stream.request_offset < fragment.len) {
            _ = self.io_turn.begin();
            if (!try udp.flushBlockedPacket(self, self.conn.?)) {
                burst = 0;
                try self.drive(deadline);
                continue;
            }
            var buffer: [q.MAX_PKTLEN_IPV4]u8 = undefined;
            var path = self.path_storage.path;
            var info: q.PacketInfo = std.mem.zeroes(q.PacketInfo);
            const remaining = fragment[stream.request_offset..];
            const vec = [_]q.Vec{.{ .base = @constCast(remaining.ptr), .len = remaining.len }};
            var consumed: isize = 0;
            const now = q.timestamp();
            const size = q.conn_writev_stream(self.conn.?, &path, &info, &buffer, buffer.len, &consumed, 0, stream.stream_id, &vec, vec.len, now);
            if (size < 0) return error.QuicWriteFailed;
            if (consumed > 0) stream.request_offset += @intCast(consumed);
            if (size > 0) {
                _ = try udp.sendPacket(self, self.conn.?, buffer[0..@intCast(size)], now);
                burst += 1;
                if (burst >= 8) {
                    burst = 0;
                    try self.drive(deadline);
                }
            } else {
                burst = 0;
                try self.drive(deadline);
            }
        }
    }
    pub fn drive(self: *Peer, deadline: u64) !void {
        if (compat.time.monotonicNs() >= deadline) return error.PeerTimeout;
        const continuation = self.io_turn.needsTurn(self.pending_packet.len != 0);
        _ = self.io_turn.begin();
        const now = q.timestamp();
        // Handling expiry or flushing can consume the pacing timer before the
        // caller gets to retry a stream write. Keep that wakeup for this turn.
        const expiry = q.c.ngtcp2_conn_get_expiry2(self.conn.?);
        if (expiry <= now) {
            if (q.c.ngtcp2_conn_handle_expiry(self.conn.?, now) != 0) return error.QuicExpiryFailed;
        }
        try self.flush();
        const blocked = self.pending_packet.len != 0;
        var fds = [_]compat.poll.pollfd{.{ .fd = self.socket, .events = compat.poll.POLL.IN | (if (blocked) compat.poll.POLL.OUT else @as(compat.poll.Events, 0)), .revents = 0 }};
        const wake_at = @min(deadline, expiry, q.c.ngtcp2_conn_get_expiry2(self.conn.?));
        const immediate = continuation or self.io_turn.needsTurn(blocked);
        const timeout = if (immediate) 0 else compat.time.pollTimeoutMs(wake_at -| compat.time.monotonicNs());
        _ = try compat.poll.poll(&fds, timeout);
        try self.receivePackets();
        try self.flush();
    }
    fn flush(self: *Peer) !void {
        if (self.http == null) return udp.flushPendingPackets(self, self.conn.?);
        var view = self.httpView();
        try h3io.writeHttp3Frames(&view);
    }
    pub fn receiveOnly(self: *Peer, deadline: u64) !void {
        const now = compat.time.monotonicNs();
        if (now >= deadline) return error.PeerTimeout;
        var fds = [_]compat.poll.pollfd{.{ .fd = self.socket, .events = compat.poll.POLL.IN, .revents = 0 }};
        _ = try compat.poll.poll(&fds, compat.time.pollTimeoutMs(deadline - now));
        try self.receiveAvailable();
    }
    pub fn receiveAvailable(self: *Peer) !void {
        _ = self.io_turn.begin();
        try self.receivePackets();
    }
    fn receivePackets(self: *Peer) !void {
        var buffer: [65535]u8 = undefined;
        var received_count: usize = 0;
        while (self.io_turn.canReceive(received_count)) : (received_count += 1) {
            const size = udp.recvPacket(self, &buffer) catch |err| switch (err) {
                error.WouldBlock => break,
                else => return err,
            };
            const n = size orelse continue;
            var info: q.PacketInfo = std.mem.zeroes(q.PacketInfo);
            var path = self.path_storage.path;
            const rc = q.conn_read_pkt(self.conn.?, &path, &info, &buffer, n, q.timestamp());
            if (rc != 0 and rc != q.c.NGTCP2_ERR_DISCARD_PKT) return error.QuicReadFailed;
        }
        if (self.trace) |trace| if (trace.failure) |err| return err;
    }
    fn qlog(user: ?*anyopaque, _: u32, data: ?*const anyopaque, len: usize) callconv(.c) void {
        if (len == 0) return;
        const self: *Peer = @ptrCast(@alignCast(user.?));
        const trace = self.trace.?;
        const bytes: [*]const u8 = @ptrCast(data.?);
        trace.observe(bytes[0..len]) catch |err| {
            if (trace.failure == null) trace.failure = err;
        };
    }
    pub fn expectClose(self: *Peer, kind: c_uint, code: u64) !void {
        const deadline = compat.time.monotonicNs() + 5 * std.time.ns_per_s;
        while (q.c.ngtcp2_conn_in_draining_period2(self.conn.?) == 0) {
            self.drive(deadline) catch |err| {
                try std.testing.expectEqual(error.QuicReadFailed, err);
                break;
            };
        }
        try std.testing.expect(q.c.ngtcp2_conn_in_draining_period2(self.conn.?) != 0);
        const close_error = q.c.ngtcp2_conn_get_ccerr2(self.conn.?);
        try std.testing.expectEqual(kind, close_error.*.type);
        try std.testing.expectEqual(code, close_error.*.error_code);
    }
    pub fn release(self: *Peer, stream: *Stream) !void {
        if (q.c.ngtcp2_conn_extend_max_stream_offset(self.conn.?, stream.stream_id, 65535) != 0) return error.WindowUpdateFailed;
        q.c.ngtcp2_conn_extend_max_offset(self.conn.?, 65535);
    }
    pub fn cancel(self: *Peer, stream: *Stream) !void {
        if (self.http) |http| {
            if (h3.conn_shutdown_stream_read(http, stream.stream_id) != 0) return error.HttpCancelFailed;
            h3.conn_shutdown_stream_write(http, stream.stream_id);
        }
        if (q.c.ngtcp2_conn_shutdown_stream(self.conn.?, 0, stream.stream_id, if (self.http != null) h3.c.NGHTTP3_H3_REQUEST_CANCELLED else 3) != 0) return error.CancelFailed;
    }
    fn cryptoConn(reference: [*c]q.c.ngtcp2_crypto_conn_ref) callconv(.c) ?*q.Connection {
        const self: *Peer = @ptrCast(@alignCast(reference.*.user_data.?));
        return self.conn;
    }
    fn received(conn: ?*q.Connection, flags: u32, id: i64, offset: u64, bytes: [*c]const u8, len: usize, user: ?*anyopaque, context: ?*anyopaque) callconv(.c) c_int {
        const self: *Peer = @ptrCast(@alignCast(user.?));
        if (self.trace) |trace| trace.received_stream_bytes += len;
        if (context) |ptr| {
            const stream: *Stream = @ptrCast(@alignCast(ptr));
            if (offset != stream.wire_len) return q.c.NGTCP2_ERR_CALLBACK_FAILURE;
            stream.wire_len += len;
        }
        if (self.http) |http| {
            const consumed = h3.conn_read_stream2(http, id, bytes, len, if (flags & q.c.NGTCP2_STREAM_DATA_FLAG_FIN != 0) 1 else 0, q.timestamp());
            if (consumed < 0) return q.c.NGTCP2_ERR_CALLBACK_FAILURE;
            // Control/QPACK streams must progress independently of the restricted response streams.
            if (id & 2 != 0) {
                _ = q.c.ngtcp2_conn_extend_max_stream_offset(conn.?, id, len);
                q.c.ngtcp2_conn_extend_max_offset(conn.?, len);
            }
            return 0;
        }
        if (id & 2 != 0) {
            _ = q.c.ngtcp2_conn_extend_max_stream_offset(conn.?, id, len);
            q.c.ngtcp2_conn_extend_max_offset(conn.?, len);
            return 0;
        }
        const stream: *Stream = @ptrCast(@alignCast(context orelse return q.c.NGTCP2_ERR_CALLBACK_FAILURE));
        if (offset != stream.len or len > stream.bytes.len - stream.len) return q.c.NGTCP2_ERR_CALLBACK_FAILURE;
        if (len != 0) @memcpy(stream.bytes[stream.len..][0..len], bytes[0..len]);
        stream.len += len;
        stream.fin = flags & q.c.NGTCP2_STREAM_DATA_FLAG_FIN != 0;
        return 0;
    }
    fn closed(_: ?*q.Connection, _: u32, id: i64, code: u64, user: ?*anyopaque, context: ?*anyopaque) callconv(.c) c_int {
        const self: *Peer = @ptrCast(@alignCast(user.?));
        if (self.http) |http| {
            const rc = h3.conn_close_stream(http, id, code);
            if (rc != 0 and rc != h3.c.NGHTTP3_ERR_STREAM_NOT_FOUND) return q.c.NGTCP2_ERR_CALLBACK_FAILURE;
        }
        if (context) |ptr| {
            const stream: *Stream = @ptrCast(@alignCast(ptr));
            stream.closes += 1;
        }
        return 0;
    }
    fn acknowledged(_: ?*q.Connection, id: i64, _: u64, len: u64, user: ?*anyopaque, context: ?*anyopaque) callconv(.c) c_int {
        const self: *Peer = @ptrCast(@alignCast(user.?));
        if (context) |ptr| {
            const stream: *Stream = @ptrCast(@alignCast(ptr));
            stream.acknowledged_bytes += len;
        }
        if (self.http) |http| {
            const rc = h3.conn_add_ack_offset(http, id, len);
            if (rc != 0 and rc != h3.c.NGHTTP3_ERR_STREAM_NOT_FOUND) return q.c.NGTCP2_ERR_CALLBACK_FAILURE;
        }
        return 0;
    }
    fn writable(_: ?*q.Connection, id: i64, _: u64, user: ?*anyopaque, _: ?*anyopaque) callconv(.c) c_int {
        const self: *Peer = @ptrCast(@alignCast(user.?));
        if (self.http) |http| {
            const rc = h3.conn_unblock_stream(http, id);
            if (rc != 0 and rc != h3.c.NGHTTP3_ERR_STREAM_NOT_FOUND) return q.c.NGTCP2_ERR_CALLBACK_FAILURE;
        }
        return 0;
    }
    fn newCid(_: ?*q.Connection, cid: [*c]q.ConnectionID, token: [*c]q.c.ngtcp2_stateless_reset_token, len: usize, _: ?*anyopaque) callconv(.c) c_int {
        var bytes: [32]u8 = undefined;
        compat.random.bytes(bytes[0..len]);
        _ = q.cid_init(cid, &bytes, len);
        compat.random.bytes(token.*.data[0..]);
        return 0;
    }
    const HttpView = struct {
        callback_error: ?anyerror = null,
        ngtcp2_conn: ?*q.Connection,
        nghttp3_conn: ?*h3.Connection,
        socket: compat.socket.socket_t,
        proxy_assoc: @FieldType(udp.Channel, "proxy_assoc") = null,
        path_storage: *q.PathStorage,
        pending_packet: *udp.PendingPacket,
        io_turn: *udp.IoTurn,
        owner: *Peer,
        control_stream_id: i64 = -1,
        qpack_enc_stream_id: i64 = -1,
        qpack_dec_stream_id: i64 = -1,
    };
    fn httpView(self: *Peer) HttpView {
        return .{ .callback_error = self.callback_error, .ngtcp2_conn = self.conn, .nghttp3_conn = self.http, .socket = self.socket, .path_storage = &self.path_storage, .pending_packet = &self.pending_packet, .io_turn = &self.io_turn, .owner = self };
    }
    // GET headers are owned by nghttp3; there is no request body backing to retire.
    pub fn noteStreamWriteFinished(_: *Peer, _: anytype, _: i64) void {}
    fn initHttp(self: *Peer) !void {
        var callbacks: h3.ConnectionCallbacks = std.mem.zeroes(h3.ConnectionCallbacks);
        callbacks.recv_data = httpData;
        callbacks.end_stream = httpEnd;
        callbacks.recv_header = httpHeader;
        var settings: h3.ConnectionSettings = undefined;
        h3.settings_default(&settings);
        settings.qpack_max_dtable_capacity = 0;
        settings.qpack_blocked_streams = 0;
        if (h3.conn_client_new(&self.http, &callbacks, &settings, null, self) != 0) return error.HttpInitFailed;
    }
    fn httpData(_: ?*h3.Connection, _: i64, bytes: [*c]const u8, len: usize, _: ?*anyopaque, context: ?*anyopaque) callconv(.c) c_int {
        const stream: *Stream = @ptrCast(@alignCast(context orelse return -1));
        if (len > stream.bytes.len - stream.len) return -1;
        if (len != 0) @memcpy(stream.bytes[stream.len..][0..len], bytes[0..len]);
        stream.len += len;
        return 0;
    }
    fn httpEnd(_: ?*h3.Connection, _: i64, _: ?*anyopaque, context: ?*anyopaque) callconv(.c) c_int {
        const stream: *Stream = @ptrCast(@alignCast(context orelse return -1));
        stream.fin = true;
        return 0;
    }
    fn httpHeader(_: ?*h3.Connection, _: i64, _: i32, name: ?*h3.c.nghttp3_rcbuf, value: ?*h3.c.nghttp3_rcbuf, _: u8, _: ?*anyopaque, context: ?*anyopaque) callconv(.c) c_int {
        const stream: *Stream = @ptrCast(@alignCast(context orelse return -1));
        const n = h3.c.nghttp3_rcbuf_get_buf(name.?);
        if (std.mem.eql(u8, n.base[0..n.len], ":status")) {
            const v = h3.c.nghttp3_rcbuf_get_buf(value.?);
            stream.status = std.fmt.parseInt(u16, v.base[0..v.len], 10) catch return -1;
        }
        return 0;
    }
};
