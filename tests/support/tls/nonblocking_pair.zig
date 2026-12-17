// Real nonblocking TLS pair with explicit server socket ownership transfer.
const std = @import("std");
const wizdns = @import("wizdns");
const compat = wizdns.platform.compat;
const tls = wizdns.internals.transport.tls.context;
const TcpPair = @import("../core/tcp_pair.zig").TcpPair;
const tmpdir = @import("../core/tmpdir.zig");

pub const Pair = struct {
    server_context: tls.TLSContext,
    client_context: tls.TLSContext,
    server: tls.TLSSession,
    client: tls.TLSSession,
    server_owned: bool = true,

    pub fn init() !Pair {
        var tmp = tmpdir.Tmp.init();
        defer tmp.deinit();
        try @import("fixtures.zig").writeDefaultTlsFixtures(&tmp);
        const cert = try tmp.pathAlloc(std.testing.allocator, "server.crt");
        defer std.testing.allocator.free(cert);
        const key = try tmp.pathAlloc(std.testing.allocator, "server.key");
        defer std.testing.allocator.free(key);
        var server_context = try tls.TLSContext.init(std.testing.allocator, .{ .cert_file = cert, .key_file = key }, true);
        errdefer server_context.deinit();
        var client_context = try tls.TLSContext.init(std.testing.allocator, .{ .insecure_skip_verify = true }, false);
        errdefer client_context.deinit();
        const sockets = try TcpPair.init();
        errdefer sockets.deinit();
        var server = try tls.TLSSession.init(&server_context, sockets.local, null);
        errdefer server.deinit();
        var client = try tls.TLSSession.init(&client_context, sockets.peer, null);
        errdefer client.deinit();
        _ = try handshake(&client, &server);
        return .{ .server_context = server_context, .client_context = client_context, .server = server, .client = client };
    }

    pub fn takeServerSocket(self: *Pair) compat.socket.socket_t {
        std.debug.assert(self.server_owned);
        self.server_owned = false;
        return self.server.socket_fd;
    }

    pub fn deinit(self: *Pair) void {
        const server_fd = self.server.socket_fd;
        const client_fd = self.client.socket_fd;
        self.server.deinit();
        self.client.deinit();
        if (self.server_owned) compat.socket.close(server_fd);
        compat.socket.close(client_fd);
        self.client_context.deinit();
        self.server_context.deinit();
    }
};

pub fn handshake(client: *tls.TLSSession, server: *tls.TLSSession) !struct {
    client_blocked: bool,
    server_blocked: bool,
} {
    var client_blocked = false;
    var server_blocked = false;
    var client_done = false;
    var server_done = false;
    var client_events: compat.poll.Events = compat.poll.POLL.OUT;
    var server_events: compat.poll.Events = compat.poll.POLL.IN;
    const deadline = compat.time.monotonicNs() + 3 * std.time.ns_per_s;
    while (!client_done or !server_done) {
        if (compat.time.monotonicNs() >= deadline) return error.HandshakeTimeout;
        if (!client_done) {
            if (client.connect()) |_| client_done = true else |err| switch (err) {
                error.WouldBlockRead => {
                    client_events = compat.poll.POLL.IN;
                    client_blocked = true;
                },
                error.WouldBlockWrite => {
                    client_events = compat.poll.POLL.OUT;
                    client_blocked = true;
                },
                else => return err,
            }
        }
        if (!server_done) {
            if (server.accept()) |_| server_done = true else |err| switch (err) {
                error.WouldBlockRead => {
                    server_events = compat.poll.POLL.IN;
                    server_blocked = true;
                },
                error.WouldBlockWrite => {
                    server_events = compat.poll.POLL.OUT;
                    server_blocked = true;
                },
                else => return err,
            }
        }
        if (client_done and server_done) break;
        var fds = [_]compat.poll.pollfd{
            .{ .fd = if (client_done) compat.poll.INVALID_FD else client.socket_fd, .events = client_events, .revents = 0 },
            .{ .fd = if (server_done) compat.poll.INVALID_FD else server.socket_fd, .events = server_events, .revents = 0 },
        };
        _ = try compat.poll.poll(&fds, try compat.net.remainingMs(deadline));
    }
    return .{ .client_blocked = client_blocked, .server_blocked = server_blocked };
}
