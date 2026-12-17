// Reliable nonblocking stream wakeup for the portable event backend.
const std = @import("std");
const builtin = @import("builtin");
const socket = @import("socket.zig");
const net = @import("net.zig");
const poll = @import("poll.zig");
const address = @import("dns_resolve.zig");

pub const SocketPair = struct {
    recv_sock: socket.socket_t,
    send_sock: socket.socket_t,
};

pub fn initSocketPair() !SocketPair {
    if (builtin.os.tag == .windows) return initLoopbackPair();
    var pair: [2]std.posix.fd_t = undefined;
    while (true) {
        const rc = std.c.socketpair(std.posix.AF.UNIX, std.posix.SOCK.STREAM, 0, &pair);
        if (rc == 0) break;
        switch (std.posix.errno(rc)) {
            .INTR => continue,
            .MFILE => return error.ProcessFdQuotaExceeded,
            .NFILE => return error.SystemFdQuotaExceeded,
            .NOMEM, .NOBUFS => return error.SystemResources,
            else => return error.EventWakeFailed,
        }
    }
    errdefer socket.close(pair[0]);
    errdefer socket.close(pair[1]);
    for (pair) |fd| {
        try socket.setNonBlocking(fd, true);
        try socket.setCloseOnExec(fd, true);
    }
    if (!@hasDecl(std.posix.MSG, "NOSIGNAL")) {
        if (@hasDecl(std.posix.SO, "NOSIGPIPE")) {
            const enabled: c_int = 1;
            try socket.setsockopt(pair[1], socket.SOL.SOCKET, std.posix.SO.NOSIGPIPE, std.mem.asBytes(&enabled));
        } else return error.UnsupportedEventBackend;
    }
    return .{ .recv_sock = pair[0], .send_sock = pair[1] };
}

fn initLoopbackPair() !SocketPair {
    return initLoopbackForAddress(address.initIp4(.{ 127, 0, 0, 1 }, 0)) catch
        initLoopbackForAddress(address.initIp6(.{ 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1 }, 0, 0, 0));
}

fn initLoopbackForAddress(addr: address.Address) !SocketPair {
    const family = addr.family();
    const listener = try socket.socketNonBlockingCloseOnExec(family, socket.SOCK.STREAM, socket.IPPROTO.TCP);
    defer socket.close(listener);
    try socket.bind(listener, addr.sockaddrConst(), addr.getOsSockLen());
    try socket.listen(listener, 1);
    var local: socket.sockaddr_storage = std.mem.zeroes(socket.sockaddr_storage);
    var len: socket.socklen_t = @sizeOf(socket.sockaddr_storage);
    try socket.getsockname(listener, @ptrCast(&local), &len);
    const sender = try socket.socketNonBlockingCloseOnExec(family, socket.SOCK.STREAM, socket.IPPROTO.TCP);
    errdefer socket.close(sender);
    socket.connect(sender, @ptrCast(&local), len) catch |err| switch (err) {
        error.WouldBlock => {},
        else => return err,
    };
    // Initialization is bounded even if local networking is filtered.
    var pending = [_]poll.pollfd{.{ .fd = sender, .events = poll.POLL.OUT, .revents = 0 }};
    if (try poll.poll(&pending, 5000) == 0) return error.Timeout;
    try net.checkConnectResult(sender);
    pending[0] = .{ .fd = listener, .events = poll.POLL.IN, .revents = 0 };
    if (try poll.poll(&pending, 5000) == 0) return error.Timeout;
    const receiver = try socket.acceptNonBlockingCloseOnExec(listener, null, null);
    errdefer socket.close(receiver);
    var expected_storage: socket.sockaddr_storage = std.mem.zeroes(socket.sockaddr_storage);
    var actual_storage: socket.sockaddr_storage = std.mem.zeroes(socket.sockaddr_storage);
    var expected_len: socket.socklen_t = @sizeOf(socket.sockaddr_storage);
    var actual_len: socket.socklen_t = @sizeOf(socket.sockaddr_storage);
    try socket.getsockname(sender, @ptrCast(&expected_storage), &expected_len);
    try socket.getpeername(receiver, @ptrCast(&actual_storage), &actual_len);
    const expected_addr = address.Address.fromSockaddrStorage(expected_storage, expected_len);
    const actual_addr = address.Address.fromSockaddrStorage(actual_storage, actual_len);
    if (!sameLoopbackPeer(expected_addr, actual_addr)) return error.EventWakeFailed;
    try socket.setTcpNoDelay(sender, true);
    return .{ .recv_sock = receiver, .send_sock = sender };
}

fn sameLoopbackPeer(a: address.Address, b: address.Address) bool {
    if (a.family() != b.family() or a.getPort() != b.getPort()) return false;
    const a_ip = a.getIpBytes() catch return false;
    const b_ip = b.getIpBytes() catch return false;
    return switch (a_ip) {
        .ip4 => |a4| switch (b_ip) {
            .ip4 => |b4| std.mem.eql(u8, &a4, &b4),
            else => false,
        },
        .ip6 => |a6| switch (b_ip) {
            .ip6 => |b6| std.mem.eql(u8, &a6, &b6),
            else => false,
        },
    };
}

pub const Wakeup = struct {
    recv_sock: socket.socket_t,
    send_sock: socket.socket_t,
    mutex: std.Io.Mutex = .init,
    pending: bool = false,

    pub fn init() !Wakeup {
        const pair = try initSocketPair();
        return .{ .recv_sock = pair.recv_sock, .send_sock = pair.send_sock };
    }

    pub fn deinit(self: *Wakeup) void {
        socket.close(self.recv_sock);
        socket.close(self.send_sock);
        self.* = undefined;
    }

    /// May run on producer threads; storage must outlive every publisher.
    pub fn wake(self: *Wakeup) !void {
        self.mutex.lockUncancelable(std.Options.debug_io);
        defer self.mutex.unlock(std.Options.debug_io);
        if (self.pending) return;
        const flags: u32 = if (builtin.os.tag != .windows and @hasDecl(std.posix.MSG, "NOSIGNAL")) std.posix.MSG.NOSIGNAL else 0;
        while (true) {
            const count = net.send(self.send_sock, &.{1}, flags) catch |err| switch (err) {
                error.Interrupted => continue,
                error.WouldBlock => {
                    self.pending = true;
                    return;
                },
                else => return error.EventWakeFailed,
            };
            if (count != 1) return error.EventWakeFailed;
            self.pending = true;
            return;
        }
    }

    /// Owner-only; EOF is a broken control channel, never an empty wakeup.
    pub fn drain(self: *Wakeup) !void {
        self.mutex.lockUncancelable(std.Options.debug_io);
        defer self.mutex.unlock(std.Options.debug_io);
        var bytes: [256]u8 = undefined;
        while (true) {
            const count = net.recv(self.recv_sock, &bytes, 0) catch |err| switch (err) {
                error.Interrupted => continue,
                error.WouldBlock => {
                    self.pending = false;
                    return;
                },
                else => return error.EventWakeFailed,
            };
            if (count == 0) return error.EventWakeFailed;
        }
    }
};
