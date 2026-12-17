// Test support for http fixture server.

const std = @import("std");
const wizdns = @import("wizdns");

const socket = wizdns.platform.compat.socket;
const net = wizdns.platform.compat.net;
const poll = wizdns.platform.compat.poll;
const dns_resolve = wizdns.platform.compat.dns_resolve;
const wakeup = wizdns.platform.compat.wakeup;
const stream_io = @import("dns_client_runtime.zig");

pub const HttpFixtureResponse = struct {
    status_code: u16 = 200,
    reason: []const u8 = "OK",
    body: []const u8 = "",
    delay_ms: u32 = 0,
    close_without_response: bool = false,
    content_type: []const u8 = "text/plain",
};

pub const SequencedHttpServer = struct {
    allocator: std.mem.Allocator = std.testing.allocator,
    listen_fd: ?socket.socket_t = null,
    wakeup_sock: ?wakeup.WakeupSocket = null,
    port: u16 = 0,
    thread: ?std.Thread = null,
    stop: std.atomic.Value(bool) = std.atomic.Value(bool).init(false),
    stopped: std.Io.Event = .unset,
    responses: []const HttpFixtureResponse = &.{},
    request_total: std.atomic.Value(u32) = std.atomic.Value(u32).init(0),

    pub fn init(self: *SequencedHttpServer, allocator: std.mem.Allocator, responses: []const HttpFixtureResponse) !void {
        if (self.thread != null or self.listen_fd != null) return error.AlreadyRunning;
        self.* = .{ .allocator = allocator, .responses = responses };
        errdefer {
            self.listen_fd = null;
            self.port = 0;
        }
        if (responses.len == 0) return error.EmptyResponseSequence;

        self.wakeup_sock = try wakeup.WakeupSocket.init();
        errdefer {
            self.wakeup_sock.?.deinit();
            self.wakeup_sock = null;
        }

        const fd = try socket.socket(socket.AF.INET, socket.SOCK.STREAM, socket.IPPROTO.TCP);
        errdefer socket.close(fd);

        try @import("../../support/core/port_reservation.zig").configureListener(fd);

        var bind_addr = dns_resolve.initIp4(.{ 127, 0, 0, 1 }, 0);
        try socket.bind(fd, bind_addr.sockaddrConst(), bind_addr.getOsSockLen());
        try socket.listen(fd, 16);
        try socket.setNonBlocking(fd, true);

        var got: dns_resolve.Address = .{ .storage = std.mem.zeroes(socket.sockaddr_storage), .len = @sizeOf(socket.sockaddr_storage) };
        try socket.getsockname(fd, got.sockaddrMut(), &got.len);
        self.listen_fd = fd;
        self.port = got.getPort();
        self.thread = try std.Thread.spawn(.{}, threadMain, .{self});
    }

    pub fn deinit(self: *SequencedHttpServer) void {
        self.stop.store(true, .seq_cst);
        self.stopped.set(std.testing.io);
        if (self.wakeup_sock) |*w| w.trigger();
        if (self.thread) |t| t.join();
        if (self.listen_fd) |fd| socket.close(fd);
        if (self.wakeup_sock) |*w| w.deinit();
        self.listen_fd = null;
        self.wakeup_sock = null;
        self.thread = null;
    }

    fn threadMain(self: *SequencedHttpServer) void {
        const wake_fd = self.wakeup_sock.?.recv_sock;
        while (!self.stop.load(.seq_cst)) {
            const conn = socket.accept(self.listen_fd.?, null, null) catch |err| switch (err) {
                error.WouldBlock => {
                    stream_io.waitSocketOrStop(self.listen_fd.?, @intCast(poll.POLL.IN), wake_fd, &self.stop, null) catch return;
                    continue;
                },
                error.Interrupted => continue,
                else => return,
            };
            defer socket.close(conn);
            if (self.stop.load(.seq_cst)) return;
            socket.setNonBlocking(conn, true) catch continue;
            self.serve(conn, wake_fd) catch continue;
        }
    }

    fn serve(self: *SequencedHttpServer, conn: socket.socket_t, wake_fd: socket.socket_t) !void {
        const deadline = net.makeDeadlineNs(300);
        var request: [2048]u8 = undefined;
        var used: usize = 0;
        while (std.mem.find(u8, request[0..used], "\r\n\r\n") == null) {
            if (used == request.len) return error.RequestTooLarge;
            try stream_io.waitSocketOrStop(conn, @intCast(poll.POLL.IN), wake_fd, &self.stop, deadline);
            const n = net.recv(conn, request[used..], 0) catch |err| switch (err) {
                error.WouldBlock, error.Interrupted => continue,
                else => return err,
            };
            if (n == 0) return error.ConnectionClosed;
            used += n;
        }
        const idx = self.request_total.fetchAdd(1, .seq_cst);
        const resp = if (idx < self.responses.len) self.responses[idx] else self.responses[self.responses.len - 1];
        if (resp.delay_ms > 0) {
            self.stopped.waitTimeout(std.testing.io, .{ .duration = .{ .raw = .fromMilliseconds(resp.delay_ms), .clock = .awake } }) catch |err| switch (err) {
                error.Timeout => {},
                else => return err,
            };
            if (self.stop.load(.seq_cst)) return error.Canceled;
        }
        if (resp.close_without_response) return;
        const rendered = try self.allocator.print(
            "HTTP/1.1 {d} {s}\r\nContent-Type: {s}\r\nContent-Length: {d}\r\nConnection: close\r\n\r\n{s}",
            .{ resp.status_code, resp.reason, resp.content_type, resp.body.len, resp.body },
        );
        defer self.allocator.free(rendered);
        try stream_io.sendAll(conn, rendered, net.makeDeadlineNs(300));
    }
};
