// Scripted resource HTTP responses with owner-thread socket I/O and interruptible shutdown.
const std = @import("std");
const compat = @import("wizdns").platform.compat;
const socket = compat.socket;
const net = compat.net;
const poll = compat.poll;

pub const ResponseServer = struct {
    state: *State,
    thread: std.Thread,
    port: u16,

    const State = struct {
        allocator: std.mem.Allocator,
        listener: socket.socket_t,
        stop: compat.wakeup.WakeupSocket,
        responses: [][]const u8,
        close_delays_ms: []?u64,
        failure: ?anyerror = null,
        attempts: ?*std.atomic.Value(usize),

        fn wait(self: *State, fd: socket.socket_t, events: i16, deadline: ?u64) !void {
            while (true) {
                var fds = [_]poll.pollfd{
                    .{ .fd = fd, .events = events, .revents = 0 },
                    .{ .fd = self.stop.recv_sock, .events = @intCast(poll.POLL.IN), .revents = 0 },
                };
                const ready = poll.poll(&fds, try net.remainingMs(deadline)) catch |err| {
                    if (err == error.Interrupted) continue;
                    return err;
                };
                if (ready == 0) return error.Timeout;
                if (fds[1].revents != 0) return error.Stopping;
                if (fds[0].revents & poll.POLL.NVAL != 0) return error.BadFileDescriptor;
                if (fds[0].revents & (events | poll.POLL.HUP | poll.POLL.ERR) != 0) return;
            }
        }

        fn servePeer(self: *State, conn: socket.socket_t, response: []const u8, delay: ?u64) !void {
            const deadline = net.makeDeadlineNs(5000);
            var request: [4096]u8 = undefined;
            var used: usize = 0;
            while (std.mem.find(u8, request[0..used], "\r\n\r\n") == null) {
                if (used == request.len) return error.RequestTooLarge;
                try self.wait(conn, @intCast(poll.POLL.IN), deadline);
                const n = net.recv(conn, request[used..], 0) catch |err| switch (err) {
                    error.WouldBlock, error.Interrupted => continue,
                    else => return err,
                };
                if (n == 0) return error.ConnectionClosed;
                used += n;
            }
            var sent: usize = 0;
            while (sent < response.len) {
                try self.wait(conn, @intCast(poll.POLL.OUT), deadline);
                const n = net.send(conn, response[sent..], 0) catch |err| switch (err) {
                    error.WouldBlock, error.Interrupted => continue,
                    else => return err,
                };
                if (n == 0) return error.ConnectionClosed;
                sent += n;
            }
            if (delay == null or delay.? != 0) {
                const close_deadline = if (delay) |ms| net.makeDeadlineNs(ms) else null;
                while (true) {
                    const remaining = net.remainingMs(close_deadline) catch |err| {
                        if (err == error.Timeout) return;
                        return err;
                    };
                    var stop = [_]poll.pollfd{.{ .fd = self.stop.recv_sock, .events = @intCast(poll.POLL.IN), .revents = 0 }};
                    const ready = poll.poll(&stop, remaining) catch |err| {
                        if (err == error.Interrupted) continue;
                        return err;
                    };
                    if (ready != 0) return error.Stopping;
                    return;
                }
            }
        }

        fn serve(self: *State) !void {
            for (self.responses, self.close_delays_ms) |response, delay| {
                const conn = while (true) {
                    try self.wait(self.listener, @intCast(poll.POLL.IN), null);
                    break socket.acceptNonBlockingCloseOnExec(self.listener, null, null) catch |err| switch (err) {
                        error.WouldBlock, error.Interrupted => continue,
                        else => return err,
                    };
                };
                defer socket.close(conn);
                if (self.attempts) |attempts| _ = attempts.fetchAdd(1, .monotonic);
                self.servePeer(conn, response, delay) catch |err| switch (err) {
                    // A client can reject a deliberately malformed response before the write completes.
                    error.ConnectionClosed, error.ConnectionReset, error.BrokenPipe => continue,
                    else => return err,
                };
            }
        }

        fn run(self: *State) void {
            self.serve() catch |err| switch (err) {
                error.Stopping => {},
                else => self.failure = err,
            };
        }
    };

    /// Scripts are copied; response bytes remain borrowed until deinit joins the owner.
    /// A null close delay holds the peer open until deinit requests stop.
    pub fn init(allocator: std.mem.Allocator, responses: []const []const u8, close_delays_ms: []const ?u64, attempts: ?*std.atomic.Value(usize)) !ResponseServer {
        if (responses.len != close_delays_ms.len) return error.InvalidTestServerConfig;
        for (close_delays_ms) |delay| {
            if (delay) |ms| if (ms > std.math.maxInt(i32)) return error.InvalidTestServerConfig;
        }
        const listener = try socket.socketNonBlockingCloseOnExec(socket.AF.INET, socket.SOCK.STREAM, socket.IPPROTO.TCP);
        errdefer socket.close(listener);
        try @import("../../support/core/port_reservation.zig").configureReservation(listener);
        var address = compat.dns_resolve.initIp4(.{ 127, 0, 0, 1 }, 0);
        try socket.bind(listener, address.sockaddrConst(), address.getOsSockLen());
        try socket.listen(listener, @intCast(@max(@as(usize, 1), responses.len)));
        try socket.getsockname(listener, address.sockaddrMut(), &address.len);
        var stop = try compat.wakeup.WakeupSocket.init();
        errdefer stop.deinit();
        const state = try allocator.create(State);
        errdefer allocator.destroy(state);
        const owned_responses = try allocator.dupe([]const u8, responses);
        errdefer allocator.free(owned_responses);
        const owned_delays = try allocator.dupe(?u64, close_delays_ms);
        errdefer allocator.free(owned_delays);
        state.* = .{ .allocator = allocator, .listener = listener, .stop = stop, .responses = owned_responses, .close_delays_ms = owned_delays, .attempts = attempts };
        return .{ .state = state, .thread = try std.Thread.spawn(.{}, State.run, .{state}), .port = address.getPort() };
    }

    pub fn deinit(self: *ResponseServer) !void {
        self.state.stop.trigger();
        self.thread.join();
        const state = self.state;
        const failure = state.failure;
        socket.close(state.listener);
        state.stop.deinit();
        state.allocator.free(state.responses);
        state.allocator.free(state.close_delays_ms);
        state.allocator.destroy(state);
        if (failure) |err| return err;
    }
};
