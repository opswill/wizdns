// Direction-independent BoringSSL TLS context, session cache, and nonblocking session wrapper.

const std = @import("std");
const ssl = @import("../../platform/mod.zig").bindings.ssl;
const platform = @import("../../platform/mod.zig");
const compat_socket = platform.compat.socket;

/// 传输层 TLS 版本。
pub const TLSVersion = enum {
    tls_1_0,
    tls_1_1,
    tls_1_2,
    tls_1_3,

    pub fn toBoringSSL(self: TLSVersion) u16 {
        return switch (self) {
            .tls_1_0 => ssl.TLS1_VERSION,
            .tls_1_1 => ssl.TLS1_1_VERSION,
            .tls_1_2 => ssl.TLS1_2_VERSION,
            .tls_1_3 => ssl.TLS1_3_VERSION,
        };
    }
};

pub fn parseTlsVersionString(s: []const u8) ?TLSVersion {
    if (std.mem.eql(u8, s, "1.0")) return .tls_1_0;
    if (std.mem.eql(u8, s, "1.1")) return .tls_1_1;
    if (std.mem.eql(u8, s, "1.2")) return .tls_1_2;
    if (std.mem.eql(u8, s, "1.3")) return .tls_1_3;
    return null;
}

/// transport 层通用 TLS 配置。
pub const TLSConfig = struct {
    server_name: ?[]const u8 = null,
    ca_file: ?[]const u8 = null,
    ca_path: ?[]const u8 = null,
    cert_file: ?[]const u8 = null,
    key_file: ?[]const u8 = null,
    insecure_skip_verify: bool = false,
    min_version: TLSVersion = .tls_1_2,
    alpn_protocols: ?[]const []const u8 = null,
    /// Borrowed during driver assembly. Each SSL_CTX retains its own reference.
    trust_store: ?*ssl.X509_STORE = null,

    pub fn acquireTrustStore(self: TLSConfig, allocator: std.mem.Allocator) !?*ssl.X509_STORE {
        if (self.insecure_skip_verify) return null;
        if (self.trust_store) |store| return ssl.X509_STORE_dup_ref(store);

        const store = ssl.X509_STORE_new() orelse return error.OutOfMemory;
        errdefer ssl.X509_STORE_free(store);
        if (self.ca_file == null and self.ca_path == null) {
            if (ssl.X509_STORE_set_default_paths(store) != 1) return error.SSLLoadCAFailed;
        } else {
            const file = if (self.ca_file) |path| try dupeSafeCPath(allocator, path) else null;
            defer if (file) |value| allocator.free(value);
            const dir = if (self.ca_path) |path| try dupeSafeCPath(allocator, path) else null;
            defer if (dir) |value| allocator.free(value);
            if (ssl.X509_STORE_load_locations(store, if (file) |f| f.ptr else null, if (dir) |d| d.ptr else null) != 1) return error.SSLLoadCAFailed;
        }
        return store;
    }
};

// 服务端 ALPN 选择需要同时拿到 supported buffer 的 ptr+len。
const AlpnSupported = extern struct {
    ptr: [*]const u8,
    len: c_uint,
};

/// Configure peer DNS/IP identity and DNS SNI; certificate verification remains controlled by the context.
pub fn configureClientIdentity(allocator: std.mem.Allocator, session: *ssl.SSL, name: []const u8) !void {
    if (name.len == 0 or std.mem.findScalar(u8, name, 0) != null) return error.InvalidHostName;
    const name_z = try allocator.dupeSentinel(u8, name, 0);
    defer allocator.free(name_z);
    if (platform.compat.dns_resolve.isIpAddress(name)) {
        if (ssl.X509_VERIFY_PARAM_set1_ip_asc(ssl.SSL_get0_param(session), name_z) != 1) return error.SSLSetPeerIdentityFailed;
    } else {
        if (ssl.SSL_set1_host(session, name_z) != 1) return error.SSLSetPeerIdentityFailed;
        if (ssl.SSL_set_tlsext_host_name(session, name_z) != 1) return error.SSLSetSNIFailed;
    }
}

/// Thread-safe client TLS session cache using SSL_CTX_sess_set_new_cb for TLS 1.2 and TLS 1.3 resumption.
pub const ClientSessionCache = struct {
    mutex: std.Io.Mutex = .init,
    session: ?*ssl.SSL_SESSION = null,

    pub fn deinit(self: *ClientSessionCache) void {
        self.mutex.lockUncancelable(std.Options.debug_io);
        const existing = self.session;
        self.session = null;
        self.mutex.unlock(std.Options.debug_io);
        if (existing) |sess| ssl.SSL_SESSION_free(sess);
    }

    pub fn attach(self: *ClientSessionCache, ctx: *ssl.SSL_CTX) void {
        _ = ssl.SSL_CTX_set_session_cache_mode(ctx, ssl.SSL_SESS_CACHE_CLIENT);
        _ = ssl.SSL_CTX_set_ex_data(ctx, 0, self);
        ssl.SSL_CTX_sess_set_new_cb(ctx, onNewSessionCb);
    }

    pub fn detach(ctx: *ssl.SSL_CTX) void {
        ssl.SSL_CTX_sess_set_new_cb(ctx, null);
        _ = ssl.SSL_CTX_set_ex_data(ctx, 0, null);
    }

    /// Acquire a ref-counted SSL_SESSION for resumption; caller must release with SSL_SESSION_free.
    pub fn acquire(self: *ClientSessionCache) ?*ssl.SSL_SESSION {
        self.mutex.lockUncancelable(std.Options.debug_io);
        defer self.mutex.unlock(std.Options.debug_io);
        const sess = self.session orelse return null;
        if (ssl.SSL_SESSION_up_ref(sess) != 1) return null;
        return sess;
    }

    pub fn applyTo(self: *ClientSessionCache, session: *ssl.SSL) void {
        const cached = self.acquire() orelse return;
        defer ssl.SSL_SESSION_free(cached);
        _ = ssl.SSL_set_session(session, cached);
    }

    pub fn storeOwned(self: *ClientSessionCache, new_session: *ssl.SSL_SESSION) void {
        self.mutex.lockUncancelable(std.Options.debug_io);
        const prev = self.session;
        self.session = new_session;
        self.mutex.unlock(std.Options.debug_io);
        if (prev) |old| ssl.SSL_SESSION_free(old);
    }

    fn onNewSessionCb(ssl_handle: ?*ssl.SSL, new_session: ?*ssl.SSL_SESSION) callconv(.c) c_int {
        const handle = ssl_handle orelse return 0;
        const sess = new_session orelse return 0;
        const ctx = ssl.SSL_get_SSL_CTX(handle) orelse return 0;
        const raw = ssl.SSL_CTX_get_ex_data(ctx, 0) orelse return 0;
        const cache: *ClientSessionCache = @ptrCast(@alignCast(raw));
        cache.storeOwned(sess);
        return 1;
    }
};

/// TLS Context wrapper for BoringSSL
pub const TLSContext = struct {
    ctx: *ssl.SSL_CTX,
    allocator: std.mem.Allocator,
    is_server: bool,

    // 服务端 ALPN 选择回调需要一个“supported protocols”的持久缓冲区。
    // 这里用 length-prefixed 格式（与 ALPN 扩展一致）。
    alpn_supported_buf: ?[]u8 = null,
    // 回调参数（ptr+len），用于 SSL_select_next_proto。
    alpn_supported_arg: ?*AlpnSupported = null,

    pub fn init(
        allocator: std.mem.Allocator,
        tls_config: TLSConfig,
        is_server: bool,
    ) !TLSContext {
        // Initialize SSL library
        _ = ssl.OPENSSL_init_ssl(0, null);

        // Create SSL context
        const method = if (is_server)
            ssl.TLS_server_method()
        else
            ssl.TLS_client_method();

        const ctx = ssl.SSL_CTX_new(method) orelse return error.SSLContextCreationFailed;
        errdefer ssl.SSL_CTX_free(ctx);
        // Enable partial writes and moving write buffers for non-blocking I/O retries.
        _ = ssl.SSL_CTX_set_mode(ctx, ssl.SSL_MODE_ENABLE_PARTIAL_WRITE | ssl.SSL_MODE_ACCEPT_MOVING_WRITE_BUFFER);

        // Stateless tickets preserve resumption without retaining connection history.
        if (is_server) {
            _ = ssl.SSL_CTX_set_session_cache_mode(ctx, ssl.SSL_SESS_CACHE_OFF);
            _ = ssl.SSL_CTX_set_timeout(ctx, 600);
            _ = ssl.SSL_CTX_set_num_tickets(ctx, 6);
        }

        // Set minimum TLS version
        const min_version = tls_config.min_version.toBoringSSL();
        if (ssl.SSL_CTX_set_min_proto_version(ctx, min_version) != 1) {
            return error.SSLSetMinVersionFailed;
        }
        try configureContextSecurity(allocator, ctx, tls_config);

        var alpn_supported_buf: ?[]u8 = null;
        var alpn_supported_arg: ?*AlpnSupported = null;
        errdefer {
            if (alpn_supported_arg) |p| allocator.destroy(p);
            if (alpn_supported_buf) |buf| allocator.free(buf);
        }

        // Set ALPN protocols if specified
        if (tls_config.alpn_protocols) |protocols| {
            var alpn_buf = try std.ArrayList(u8).initCapacity(allocator, 256);
            defer alpn_buf.deinit(allocator);

            for (protocols) |proto| {
                if (proto.len == 0) return error.InvalidALPNProtocol;
                if (proto.len > 255) return error.ALPNProtocolTooLong;
                const len_byte: u8 = @intCast(proto.len);
                try alpn_buf.append(allocator, len_byte);
                try alpn_buf.appendSlice(allocator, proto);
            }

            if (is_server) {
                alpn_supported_buf = try alpn_buf.toOwnedSlice(allocator);
                alpn_supported_arg = try allocator.create(AlpnSupported);
                alpn_supported_arg.?.* = .{ .ptr = alpn_supported_buf.?.ptr, .len = @intCast(alpn_supported_buf.?.len) };
                ssl.SSL_CTX_set_alpn_select_cb(ctx, @ptrCast(@constCast(&alpnSelectCb)), alpn_supported_arg);
            } else {
                // BoringSSL copies the client ALPN list into SSL_CTX.
                if (ssl.SSL_CTX_set_alpn_protos(ctx, alpn_buf.items.ptr, alpn_buf.items.len) != 0) {
                    return error.SSLSetALPNFailed;
                }
            }
        }

        return TLSContext{
            .ctx = ctx,
            .allocator = allocator,
            .is_server = is_server,
            .alpn_supported_buf = alpn_supported_buf,
            .alpn_supported_arg = alpn_supported_arg,
        };
    }

    pub fn deinit(self: *TLSContext) void {
        if (self.alpn_supported_arg) |p| {
            self.allocator.destroy(p);
        }
        if (self.alpn_supported_buf) |buf| {
            self.allocator.free(buf);
        }
        ssl.SSL_CTX_free(self.ctx);
    }

    pub fn setSessionIdContext(self: *TLSContext, sid_ctx: []const u8) !void {
        if (sid_ctx.len == 0) return;
        if (ssl.SSL_CTX_set_session_id_context(self.ctx, sid_ctx.ptr, sid_ctx.len) != 1) {
            return error.SSLSetSessionIdContextFailed;
        }
    }

    pub fn createSession(self: *TLSContext) !*ssl.SSL {
        const session = ssl.SSL_new(self.ctx) orelse return error.SSLSessionCreationFailed;
        ssl.SSL_set_shed_handshake_config(session, 1);

        if (self.is_server) {
            ssl.SSL_set_accept_state(session);
        } else {
            ssl.SSL_set_connect_state(session);
        }

        return session;
    }
};

fn dupeSafeCPath(allocator: std.mem.Allocator, path: []const u8) ![:0]u8 {
    if (path.len == 0 or std.mem.findScalar(u8, path, 0) != null) return error.InvalidTLSPath;
    return allocator.dupeSentinel(u8, path, 0);
}

pub fn configureContextSecurity(
    allocator: std.mem.Allocator,
    ctx: *ssl.SSL_CTX,
    tls_config: TLSConfig,
) !void {
    if ((tls_config.cert_file != null) != (tls_config.key_file != null)) {
        return error.InvalidTLSCertificateConfig;
    }

    if (try tls_config.acquireTrustStore(allocator)) |store| {
        ssl.SSL_CTX_set_cert_store(ctx, store);
        ssl.SSL_CTX_set_verify(ctx, ssl.SSL_VERIFY_PEER, null);
    } else {
        ssl.SSL_CTX_set_verify(ctx, ssl.SSL_VERIFY_NONE, null);
    }

    if (tls_config.cert_file) |cert_file| {
        const cert_file_z = try dupeSafeCPath(allocator, cert_file);
        defer allocator.free(cert_file_z);

        if (ssl.SSL_CTX_use_certificate_chain_file(ctx, cert_file_z.ptr) != 1) {
            return error.SSLLoadCertFailed;
        }
    }

    if (tls_config.key_file) |key_file| {
        const key_file_z = try dupeSafeCPath(allocator, key_file);
        defer allocator.free(key_file_z);

        if (ssl.SSL_CTX_use_PrivateKey_file(ctx, key_file_z, ssl.SSL_FILETYPE_PEM) != 1) {
            return error.SSLLoadKeyFailed;
        }

        if (ssl.SSL_CTX_check_private_key(ctx) != 1) {
            return error.SSLKeyMismatch;
        }
    }
}

fn alpnSelectCb(
    ssl_handle: ?*ssl.SSL,
    out: [*c][*c]const u8,
    outlen: [*c]u8,
    in: [*c]const u8,
    inlen: c_uint,
    arg: ?*anyopaque,
) callconv(.c) c_int {
    _ = ssl_handle;
    if (arg == null) return ssl.SSL_TLSEXT_ERR_NOACK;

    const supported: *const AlpnSupported = @ptrCast(@alignCast(arg.?));
    if (supported.len == 0) return ssl.SSL_TLSEXT_ERR_NOACK;

    var selected_ptr: [*c]u8 = null;
    var selected_len: u8 = 0;
    const sel_rv = ssl.SSL_select_next_proto(
        @ptrCast(&selected_ptr),
        &selected_len,
        supported.ptr,
        supported.len,
        in,
        inlen,
    );
    if (sel_rv != ssl.OPENSSL_NPN_NEGOTIATED) return ssl.SSL_TLSEXT_ERR_NOACK;

    out.* = @ptrCast(selected_ptr);
    outlen.* = selected_len;
    return ssl.SSL_TLSEXT_ERR_OK;
}

/// TLS Session wrapper
pub const TLSSession = struct {
    ssl: ?*ssl.SSL,
    allocator: std.mem.Allocator,
    socket_fd: compat_socket.socket_t,

    pub fn init(ctx: *TLSContext, socket_fd: compat_socket.socket_t, server_name: ?[]const u8) !TLSSession {
        const session = try ctx.createSession();
        errdefer ssl.SSL_free(session);

        try compat_socket.setNonBlocking(socket_fd, true);
        try ssl.setSocketFd(session, socket_fd);

        if (!ctx.is_server) {
            if (server_name) |name| try configureClientIdentity(ctx.allocator, session, name);
        }

        return TLSSession{
            .ssl = session,
            .allocator = ctx.allocator,
            .socket_fd = socket_fd,
        };
    }

    pub fn deinit(self: *TLSSession) void {
        const session = self.ssl orelse return;
        // deinit 只负责释放 SSL 对象本身，不隐式发送 close_notify。
        // 是否做 TLS 优雅关闭必须由调用方显式决定，否则异常/高并发短连接路径会在释放阶段再次卡进写系统调用。
        ssl.SSL_free(session);
        self.ssl = null;
    }

    pub fn take(self: *TLSSession) TLSSession {
        // DoH dispatch 会把 TLS 会话所有权移交给 H1/H2 处理线程。
        // 这里显式把源对象置为“已转移”，避免后续关闭路径二次释放。
        const session = self.*;
        self.ssl = null;
        return session;
    }

    /// 非阻塞发送 close_notify。不会等待对端 close_notify，由调用方决定是否继续驱动读取。
    pub fn shutdownGracefully(self: *TLSSession) !void {
        const session = self.ssl orelse return;
        const ret = ssl.SSL_shutdown(session);
        if (ret == 1) return;
        if (ret == 0) {
            // ret=0 表示本端 close_notify 已送出，但未等待对端完成。
            // 非阻塞模式下由调用方决定是否继续驱动读取对端 close_notify。
            return;
        }

        const err = ssl.SSL_get_error(session, ret);
        switch (err) {
            ssl.SSL_ERROR_WANT_READ => return error.WouldBlockRead,
            ssl.SSL_ERROR_WANT_WRITE => return error.WouldBlockWrite,
            ssl.SSL_ERROR_ZERO_RETURN => return,
            ssl.SSL_ERROR_SYSCALL => {
                if (ret == 0) return;
                return switch (compat_socket.lastErrorKind()) {
                    .none, .reset, .pipe => {},
                    else => error.SSLShutdownFailed,
                };
            },
            else => return error.SSLShutdownFailed,
        }
    }

    pub fn connect(self: *TLSSession) !void {
        const session = self.ssl orelse return error.SSLConnectFailed;
        const ret = ssl.SSL_connect(session);
        if (ret == 1) return;

        const err = ssl.SSL_get_error(session, ret);
        switch (err) {
            ssl.SSL_ERROR_WANT_READ => return error.WouldBlockRead,
            ssl.SSL_ERROR_WANT_WRITE => return error.WouldBlockWrite,
            else => return error.SSLConnectFailed,
        }
    }

    pub fn accept(self: *TLSSession) !void {
        const session = self.ssl orelse return error.SSLAcceptFailed;
        const ret = ssl.SSL_accept(session);
        if (ret != 1) {
            const err = ssl.SSL_get_error(session, ret);
            if (err == ssl.SSL_ERROR_WANT_READ) return error.WouldBlockRead;
            if (err == ssl.SSL_ERROR_WANT_WRITE) return error.WouldBlockWrite;
            return error.SSLAcceptFailed;
        }
    }

    pub fn read(self: *TLSSession, buffer: []u8) !usize {
        const session = self.ssl orelse return error.SSLReadFailed;
        if (buffer.len == 0) return 0;
        const chunk_len: c_int = @intCast(@min(buffer.len, @as(usize, std.math.maxInt(c_int))));
        const ret = ssl.SSL_read(session, buffer.ptr, chunk_len);
        if (ret <= 0) {
            const err = ssl.SSL_get_error(session, ret);
            if (err == ssl.SSL_ERROR_WANT_READ) return error.WouldBlockRead;
            if (err == ssl.SSL_ERROR_WANT_WRITE) return error.WouldBlockWrite;
            if (err == ssl.SSL_ERROR_ZERO_RETURN) return 0;
            if (err == ssl.SSL_ERROR_SYSCALL) {
                // BoringSSL bio_clear_socket_error() is a no-op, so ret == 0 (unexpected EOF)
                // must be recognized without relying on stale thread-local errno.
                if (ret == 0) return 0;
                if (compat_socket.lastErrorKind() == .reset) return 0;
            }
            return error.SSLReadFailed;
        }
        return @intCast(ret);
    }

    pub fn write(self: *TLSSession, data: []const u8) !usize {
        const session = self.ssl orelse return error.SSLWriteFailed;
        if (data.len == 0) return 0;
        const chunk_len: c_int = @intCast(@min(data.len, @as(usize, std.math.maxInt(c_int))));
        const ret = ssl.SSL_write(session, data.ptr, chunk_len);
        if (ret <= 0) {
            const err = ssl.SSL_get_error(session, ret);
            if (err == ssl.SSL_ERROR_WANT_READ) return error.WouldBlockRead;
            if (err == ssl.SSL_ERROR_WANT_WRITE) return error.WouldBlockWrite;
            return error.SSLWriteFailed;
        }
        return @intCast(ret);
    }

    pub fn hasPendingPlaintext(self: *const TLSSession) bool {
        const session = self.ssl orelse return false;
        // Includes buffered records that may still require processing; read can still block.
        return ssl.SSL_has_pending(session) != 0;
    }

    pub fn setSessionForResumption(self: *TLSSession, cached: *ssl.SSL_SESSION) !void {
        const session = self.ssl orelse return error.SSLSetSessionFailed;
        if (ssl.SSL_set_session(session, cached) != 1) {
            return error.SSLSetSessionFailed;
        }
    }

    pub fn copySessionForReuse(self: *TLSSession) ?*ssl.SSL_SESSION {
        const session = self.ssl orelse return null;
        return ssl.SSL_get1_session(session);
    }

    pub fn getSelectedAlpn(self: *TLSSession) []const u8 {
        const session = self.ssl orelse return "";
        var data: [*c]const u8 = null;
        var len: c_uint = 0;
        ssl.SSL_get0_alpn_selected(session, &data, &len);
        if (data == null or len == 0) return "";
        return data[0..len];
    }
};
