// Connected nonblocking loopback TCP sockets for transport regression tests.
const wizdns = @import("wizdns");
const socket = wizdns.platform.compat.socket;
const address = wizdns.platform.compat.dns_resolve;
const net = wizdns.platform.compat.net;

pub const TcpPair = struct {
    local: socket.socket_t,
    peer: socket.socket_t,

    pub fn init() !TcpPair {
        var addr = address.initIp4(.{ 127, 0, 0, 1 }, 0);
        const listener = try socket.socket(addr.family(), socket.SOCK.STREAM, socket.IPPROTO.TCP);
        defer socket.close(listener);
        try socket.bind(listener, addr.sockaddrConst(), addr.getOsSockLen());
        try socket.listen(listener, 1);
        try socket.getsockname(listener, addr.sockaddrMut(), &addr.len);
        const local = try socket.socketNonBlockingCloseOnExec(addr.family(), socket.SOCK.STREAM, socket.IPPROTO.TCP);
        errdefer socket.close(local);
        socket.connect(local, addr.sockaddrConst(), addr.getOsSockLen()) catch |err| switch (err) {
            error.WouldBlock, error.Interrupted => {},
            else => return err,
        };
        try net.waitConnect(local, net.makeDeadlineNs(1000));
        const peer = try socket.accept(listener, null, null);
        errdefer socket.close(peer);
        try socket.setNonBlocking(peer, true);
        return .{ .local = local, .peer = peer };
    }

    pub fn deinit(self: TcpPair) void {
        socket.close(self.local);
        socket.close(self.peer);
    }
};
