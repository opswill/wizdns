// DoT TCP socket and TLS session helpers.

const socket_retirement = @import("../../../runtime/socket_retirement.zig");

const protocol = @import("../protocol.zig");
const TLSContext = @import("../../../transport/tls/context.zig").TLSContext;
const TLSSession = @import("../../../transport/tls/context.zig").TLSSession;
const ClientSessionCache = @import("../../../transport/tls/context.zig").ClientSessionCache;
const platform = @import("../../../platform/mod.zig");

const compat_socket = platform.compat.socket;
const compat_net = platform.compat.net;
const dns_resolve = platform.compat.dns_resolve;

pub const Phase = enum {
    idle,
    connecting,
    handshaking,
    active,
};

pub const HandshakeProgress = enum {
    active,
    need_read,
    need_write,
};

pub fn openTcpSocket(
    config: protocol.ProtocolConfig,
    address: dns_resolve.Address,
) !compat_socket.socket_t {
    if (config.proxy != null) return error.InvalidState;

    const fd = try compat_socket.socketNonBlockingCloseOnExec(
        address.family(),
        compat_socket.SOCK.STREAM,
        compat_socket.IPPROTO.TCP,
    );
    errdefer compat_socket.close(fd);
    compat_socket.connect(fd, address.sockaddrConst(), address.getOsSockLen()) catch |err| {
        if (err != error.WouldBlock and err != error.Interrupted) return err;
    };
    return fd;
}

pub fn finishConnect(
    tls_ctx: *TLSContext,
    fd: compat_socket.socket_t,
    server_name: ?[]const u8,
    session_cache: *ClientSessionCache,
) !TLSSession {
    try compat_net.checkConnectResult(fd);
    compat_socket.setTcpNoDelay(fd, true) catch {};

    session_cache.attach(tls_ctx.ctx);
    var tls_session = try TLSSession.init(tls_ctx, fd, server_name);
    errdefer tls_session.deinit();

    if (tls_session.ssl) |handle| session_cache.applyTo(handle);

    return tls_session;
}

pub fn driveHandshake(session: *TLSSession) !HandshakeProgress {
    session.connect() catch |err| {
        if (err == error.WouldBlockRead) return .need_read;
        if (err == error.WouldBlockWrite) return .need_write;
        return err;
    };
    return .active;
}

pub fn close(retirement: ?socket_retirement.Sink, tls_session: *?TLSSession, socket_fd: *?compat_socket.socket_t) void {
    if (tls_session.*) |*session| {
        session.deinit();
        tls_session.* = null;
    }
    if (socket_fd.*) |fd| socket_retirement.close(retirement, fd);
    socket_fd.* = null;
}
