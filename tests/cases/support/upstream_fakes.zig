// Test support for upstream fakes.

const std = @import("std");
const client = @import("dns_client_runtime.zig");
const port_reservation = @import("../../support/core/port_reservation.zig");

fn bindLoopbackListener(requested_port: u16) !struct { fd: client.socket.socket_t, port: u16 } {
    const fd = try client.socket.socket(client.socket.AF.INET, client.socket.SOCK.STREAM, client.socket.IPPROTO.TCP);
    errdefer client.socket.close(fd);
    try port_reservation.configureListener(fd);

    var addr = client.dns_resolve.initIp4(.{ 127, 0, 0, 1 }, requested_port);
    try client.socket.bind(fd, addr.sockaddrConst(), addr.getOsSockLen());
    try client.socket.listen(fd, 16);
    try client.socket.setNonBlocking(fd, true);

    var got: client.dns_resolve.Address = .{ .storage = std.mem.zeroes(client.socket.sockaddr_storage), .len = @sizeOf(client.socket.sockaddr_storage) };
    try client.socket.getsockname(fd, got.sockaddrMut(), &got.len);
    return .{ .fd = fd, .port = got.getPort() };
}

fn acceptOrStop(listen_fd: client.socket.socket_t, wake_fd: client.socket.socket_t, stop: *const std.atomic.Value(bool)) ?client.socket.socket_t {
    while (!stop.load(.seq_cst)) {
        var src = client.dns_resolve.initIp4(.{ 127, 0, 0, 1 }, 0);
        var src_len: client.socket.socklen_t = src.getOsSockLen();
        const conn = client.socket.accept(listen_fd, src.sockaddrMut(), &src_len) catch |err| switch (err) {
            error.WouldBlock => {
                client.waitSocketOrStop(listen_fd, @intCast(client.poll.POLL.IN), wake_fd, stop, null) catch return null;
                continue;
            },
            error.Interrupted => continue,
            else => return null,
        };
        return conn;
    }
    return null;
}

pub const TcpUpstreamServer = struct {
    listen_fd: ?client.socket.socket_t = null,
    wakeup: ?client.wakeup.WakeupSocket = null,
    thread: ?std.Thread = null,
    stop: std.atomic.Value(bool) = std.atomic.Value(bool).init(false),
    port: u16 = 0,
    rcode: u4 = 5,

    pub fn init(self: *TcpUpstreamServer, requested_port: u16, rcode: u4) !void {
        if (self.thread != null or self.listen_fd != null) return error.AlreadyRunning;
        errdefer {
            self.listen_fd = null;
            self.port = 0;
        }
        self.stop.store(false, .seq_cst);
        self.rcode = rcode;

        self.wakeup = try client.wakeup.WakeupSocket.init();
        errdefer {
            self.wakeup.?.deinit();
            self.wakeup = null;
        }

        const bound = try bindLoopbackListener(requested_port);
        errdefer client.socket.close(bound.fd);
        self.port = bound.port;
        self.listen_fd = bound.fd;
        self.thread = try std.Thread.spawn(.{}, threadMain, .{self});
    }

    pub fn deinit(self: *TcpUpstreamServer) void {
        self.stop.store(true, .seq_cst);
        if (self.wakeup) |*w| w.trigger();
        if (self.thread) |t| t.join();
        self.thread = null;
        if (self.listen_fd) |fd| client.socket.close(fd);
        self.listen_fd = null;
        if (self.wakeup) |*w| w.deinit();
        self.wakeup = null;
    }

    fn threadMain(self: *TcpUpstreamServer) void {
        const allocator = std.testing.allocator;
        const wake_fd = self.wakeup.?.recv_sock;

        while (acceptOrStop(self.listen_fd.?, wake_fd, &self.stop)) |conn| {
            defer client.socket.close(conn);
            client.socket.setNonBlocking(conn, true) catch continue;

            // Serve every query on the connection so clients can reuse/pipeline
            // TCP DNS sessions instead of racing the fake server's close.
            while (!self.stop.load(.seq_cst)) {
                const deadline = client.net.makeDeadlineNs(1000);
                var len_buf: [2]u8 = undefined;
                client.recvExactOrStop(conn, len_buf[0..], wake_fd, &self.stop, deadline) catch break;
                const qlen: usize = std.mem.readInt(u16, len_buf[0..2], .big);
                if (qlen == 0) break;

                const q = allocator.alloc(u8, qlen) catch break;
                defer allocator.free(q);
                client.recvExactOrStop(conn, q, wake_fd, &self.stop, deadline) catch break;

                const resp_payload = client.dns.buildRejectResponse(q, self.rcode, allocator) catch break;
                defer allocator.free(resp_payload);

                var out = allocator.alloc(u8, 2 + resp_payload.len) catch break;
                defer allocator.free(out);
                std.mem.writeInt(u16, out[0..2], @intCast(resp_payload.len), .big);
                @memcpy(out[2..], resp_payload);
                client.sendAll(conn, out, deadline) catch break;
            }
        }
    }
};

pub const DotUpstreamServer = struct {
    allocator: std.mem.Allocator = std.testing.allocator,
    listen_fd: ?client.socket.socket_t = null,
    wakeup: ?client.wakeup.WakeupSocket = null,
    tls_ctx: ?client.tls_context.TLSContext = null,
    thread: ?std.Thread = null,
    stop: std.atomic.Value(bool) = std.atomic.Value(bool).init(false),
    port: u16 = 0,
    rcode: u4 = 5,

    pub fn init(self: *DotUpstreamServer, requested_port: u16, cert_file: []const u8, key_file: []const u8, rcode: u4) !void {
        if (self.thread != null or self.listen_fd != null) return error.AlreadyRunning;
        errdefer {
            self.listen_fd = null;
            self.port = 0;
        }
        self.stop.store(false, .seq_cst);
        self.rcode = rcode;

        self.tls_ctx = try client.tls_context.TLSContext.init(self.allocator, .{
            .cert_file = cert_file,
            .key_file = key_file,
            .insecure_skip_verify = true,
            .min_version = .tls_1_2,
        }, true);
        errdefer {
            self.tls_ctx.?.deinit();
            self.tls_ctx = null;
        }

        self.wakeup = try client.wakeup.WakeupSocket.init();
        errdefer {
            self.wakeup.?.deinit();
            self.wakeup = null;
        }

        const bound = try bindLoopbackListener(requested_port);
        errdefer client.socket.close(bound.fd);
        self.port = bound.port;
        self.listen_fd = bound.fd;
        self.thread = try std.Thread.spawn(.{}, threadMain, .{self});
    }

    pub fn deinit(self: *DotUpstreamServer) void {
        self.stop.store(true, .seq_cst);
        if (self.wakeup) |*w| w.trigger();
        if (self.thread) |t| t.join();
        self.thread = null;
        if (self.listen_fd) |fd| client.socket.close(fd);
        self.listen_fd = null;
        if (self.wakeup) |*w| w.deinit();
        self.wakeup = null;
        if (self.tls_ctx) |*ctx| ctx.deinit();
        self.tls_ctx = null;
    }

    fn threadMain(self: *DotUpstreamServer) void {
        const allocator = self.allocator;
        const wake_fd = self.wakeup.?.recv_sock;

        while (acceptOrStop(self.listen_fd.?, wake_fd, &self.stop)) |conn| {
            defer client.socket.close(conn);
            client.socket.setNonBlocking(conn, true) catch continue;
            var tls_session = client.tls_context.TLSSession.init(&self.tls_ctx.?, conn, null) catch continue;
            defer tls_session.deinit();
            client.tlsHandshakeServer(&tls_session, 2000) catch continue;

            var served: usize = 0;
            while (!self.stop.load(.seq_cst)) {
                var len_buf: [2]u8 = undefined;
                const deadline = client.net.makeDeadlineNs(if (served == 0) 2000 else 1000);
                client.tlsReadExactOrStop(&tls_session, len_buf[0..], wake_fd, &self.stop, deadline) catch break;
                const qlen: usize = std.mem.readInt(u16, len_buf[0..2], .big);
                if (qlen == 0) break;

                const q = allocator.alloc(u8, qlen) catch break;
                defer allocator.free(q);
                client.tlsReadExactOrStop(&tls_session, q, wake_fd, &self.stop, deadline) catch break;

                const resp_payload = client.dns.buildRejectResponse(q, self.rcode, allocator) catch break;
                defer allocator.free(resp_payload);

                var out = allocator.alloc(u8, 2 + resp_payload.len) catch break;
                defer allocator.free(out);
                std.mem.writeInt(u16, out[0..2], @intCast(resp_payload.len), .big);
                @memcpy(out[2..], resp_payload);
                client.transport_io.tlsWriteAll(&tls_session, out, 2000) catch break;
                served += 1;
            }
        }
    }
};
