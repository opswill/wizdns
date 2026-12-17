// TLS protocol cleanup preserves adopted sockets until their event owner retires them.
const std = @import("std");
const wizdns = @import("wizdns");
const socket = wizdns.platform.compat.socket;
const dns_resolve = wizdns.platform.compat.dns_resolve;
const tls = wizdns.internals.transport.tls.context;
const Body = wizdns.runtime.response_body.ResponseBody;

const Connection = struct {
    allocator: std.mem.Allocator = std.testing.allocator,
    tls_session: tls.TLSSession,
    socket_owned: bool,
    transport_closed: std.atomic.Value(bool) = .init(false),
    handshake_done: bool = false,
    query_buf: ?[]u8 = null,
    operation: struct {
        pub fn deinit(_: *@This()) void {}
    } = .{},
    response_body_owner: Body = .empty,
    response_body: []const u8 = &.{},
    response_body_off: usize = 0,
    response_prefix_off: usize = 0,
};
const DotResources = wizdns.internals.ingress.dot_connection_resources.Handler(struct {
    pub const Conn = Connection;
});
const Http1Resources = wizdns.internals.ingress.doh.h1_connection_resources.Handler(struct {});

fn boundSocket() !socket.socket_t {
    const address = try dns_resolve.parseIpLiteral("127.0.0.1", 0);
    const fd = try socket.socket(address.family(), socket.SOCK.STREAM, socket.IPPROTO.TCP);
    errdefer socket.close(fd);
    try socket.bind(fd, address.sockaddrConst(), address.len);
    return fd;
}

fn expectSocketOpen(fd: socket.socket_t) !void {
    var address = try dns_resolve.parseIpLiteral("127.0.0.1", 0);
    try socket.getsockname(fd, address.sockaddrMut(), &address.len);
}

fn expectSocketClosed(fd: socket.socket_t) !void {
    var address = try dns_resolve.parseIpLiteral("127.0.0.1", 0);
    try std.testing.expectError(error.GetSockNameFailed, socket.getsockname(fd, address.sockaddrMut(), &address.len));
}

test "stream transport cleanup frees TLS while adopted socket remains open" {
    var context = try tls.TLSContext.init(std.testing.allocator, .{ .insecure_skip_verify = true }, false);
    defer context.deinit();
    for ([_]bool{ false, true }) |http1| {
        const fd = try boundSocket();
        defer socket.close(fd);
        var conn: Connection = .{ .tls_session = try tls.TLSSession.init(&context, fd, null), .socket_owned = false };
        defer conn.tls_session.deinit();
        try std.testing.expect(conn.tls_session.ssl != null);
        for (0..2) |_| {
            if (http1) Http1Resources.closeTransport(&conn, false) else DotResources.closeTransport(&conn);
            try std.testing.expect(conn.tls_session.ssl == null);
            try expectSocketOpen(fd);
        }
        if (!http1) {
            DotResources.deinitResources(&conn);
            try expectSocketOpen(fd);
        }
    }
}

test "stream unadopted cleanup releases TLS and closes its owned socket exactly once" {
    var context = try tls.TLSContext.init(std.testing.allocator, .{ .insecure_skip_verify = true }, false);
    defer context.deinit();
    for ([_]bool{ false, true }) |http1| {
        const fd = try boundSocket();
        var fd_open = true;
        defer if (fd_open) socket.close(fd);
        var conn: Connection = .{ .tls_session = try tls.TLSSession.init(&context, fd, null), .socket_owned = true };
        defer conn.tls_session.deinit();
        if (http1) Http1Resources.closeTransport(&conn, false) else DotResources.deinitResources(&conn);
        fd_open = false;
        try std.testing.expect(!conn.socket_owned);
        try std.testing.expect(conn.tls_session.ssl == null);
        try expectSocketClosed(fd);
        const unrelated = try boundSocket();
        defer socket.close(unrelated);
        if (http1) Http1Resources.closeTransport(&conn, false) else DotResources.deinitResources(&conn);
        try expectSocketOpen(unrelated);
    }
}
