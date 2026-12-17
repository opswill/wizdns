// transport/socks5/negotiation.zig - Nonblocking SOCKS5 authentication and command negotiation.

const std = @import("std");
const retirement = @import("../../runtime/socket_retirement.zig");
const shared = @import("address.zig");
const platform = @import("../../platform/mod.zig");

const compat_socket = platform.compat.socket;
const compat_net = platform.compat.net;
const dns_resolve = platform.compat.dns_resolve;

pub const AsyncWait = enum {
    none,
    read,
    write,
};

pub const AsyncProgress = enum {
    pending,
    connected,
};

const AsyncPhase = enum {
    idle,
    proxy_connecting,
    write_methods,
    read_method,
    write_auth,
    read_auth,
    write_connect,
    read_reply_header,
    read_reply_domain_len,
    read_reply_bound,
    connected,
};

pub const AsyncNegotiation = struct {
    command: u8 = shared.CMD_CONNECT,
    reply_atyp: u8 = 0,
    proxy: shared.ProxyConfig,
    target: dns_resolve.Address,
    proxy_addr: dns_resolve.Address,
    sockfd: ?compat_socket.socket_t = null,
    socket_retirement: ?retirement.Sink = null,
    phase: AsyncPhase = .idle,
    wait: AsyncWait = .none,
    write_buf: [shared.AUTH_REQUEST_MAX]u8 = undefined,
    write_off: usize = 0,
    write_len: usize = 0,
    read_buf: [257]u8 = undefined,
    read_off: usize = 0,
    read_len: usize = 0,
    selected_method: u8 = shared.AUTH_NO_AUTH,
    reply_addr_len: usize = 0,

    pub fn initResolved(proxy: shared.ProxyConfig, target: dns_resolve.Address, proxy_addr: dns_resolve.Address) AsyncNegotiation {
        return .{
            .proxy = proxy,
            .target = target,
            .proxy_addr = proxy_addr,
        };
    }

    pub fn deinit(self: *AsyncNegotiation) void {
        if (self.sockfd) |fd| {
            retirement.close(self.socket_retirement, fd);
            self.sockfd = null;
        }
        self.phase = .idle;
        self.wait = .none;
    }

    pub fn socketFd(self: *const AsyncNegotiation) ?compat_socket.socket_t {
        return self.sockfd;
    }

    pub fn waitFor(self: *const AsyncNegotiation) AsyncWait {
        return self.wait;
    }

    pub fn takeSocket(self: *AsyncNegotiation) !compat_socket.socket_t {
        if (self.phase != .connected) return error.InvalidState;
        const fd = self.sockfd orelse return error.InvalidState;
        self.sockfd = null;
        self.wait = .none;
        return fd;
    }

    pub fn drive(self: *AsyncNegotiation, readable: bool, writable: bool) !AsyncProgress {
        while (true) {
            switch (self.phase) {
                .idle => {
                    const fd = try compat_socket.socketNonBlockingCloseOnExec(
                        self.proxy_addr.family(),
                        compat_socket.SOCK.STREAM,
                        compat_socket.IPPROTO.TCP,
                    );
                    errdefer compat_socket.close(fd);

                    compat_socket.connect(fd, self.proxy_addr.sockaddrConst(), self.proxy_addr.getOsSockLen()) catch |err| {
                        if (err != error.WouldBlock and err != error.Interrupted) return err;
                    };
                    self.sockfd = fd;
                    self.phase = .proxy_connecting;
                    self.wait = .write;
                    return .pending;
                },
                .proxy_connecting => {
                    if (!readable and !writable) return .pending;
                    const fd = self.sockfd orelse return error.InvalidState;
                    if (!try compat_net.connectCompleted(fd)) {
                        if (readable) return error.ConnectFailed;
                        return .pending;
                    }
                    self.setWriteLen((try shared.buildMethodRequest(self.proxy, &self.write_buf)).len);
                    self.phase = .write_methods;
                },
                .write_methods => {
                    if (!try self.flushWrite()) return .pending;
                    self.setRead(2);
                    self.phase = .read_method;
                },
                .read_method => {
                    if (!try self.fillRead()) return .pending;
                    if (self.read_buf[0] != shared.SOCKS5_VER) return error.InvalidSocks5Version;
                    if (self.read_buf[1] == shared.AUTH_NO_ACCEPTABLE) return error.NoAcceptableSocks5AuthMethod;
                    self.selected_method = self.read_buf[1];
                    if (self.selected_method == shared.AUTH_USER_PASS) {
                        self.setWriteLen((try shared.buildAuthRequest(self.proxy, &self.write_buf)).len);
                        self.phase = .write_auth;
                    } else if (self.selected_method == shared.AUTH_NO_AUTH) {
                        self.setWriteLen((try shared.buildCommandRequestForIp(&self.write_buf, self.command, self.target)).len);
                        self.phase = .write_connect;
                    } else {
                        return error.UnsupportedSocks5AuthMethod;
                    }
                },
                .write_auth => {
                    if (!try self.flushWrite()) return .pending;
                    self.setRead(2);
                    self.phase = .read_auth;
                },
                .read_auth => {
                    if (!try self.fillRead()) return .pending;
                    if (self.read_buf[0] != 0x01 or self.read_buf[1] != 0x00) return error.Socks5AuthFailed;
                    self.setWriteLen((try shared.buildCommandRequestForIp(&self.write_buf, self.command, self.target)).len);
                    self.phase = .write_connect;
                },
                .write_connect => {
                    if (!try self.flushWrite()) return .pending;
                    self.setRead(4);
                    self.phase = .read_reply_header;
                },
                .read_reply_header => {
                    if (!try self.fillRead()) return .pending;
                    self.reply_atyp = try shared.parseReplyHeader(self.read_buf[0..4]);
                    switch (self.reply_atyp) {
                        shared.ATYP_IPV4 => {
                            self.reply_addr_len = 4;
                            self.setRead(self.reply_addr_len + 2);
                            self.phase = .read_reply_bound;
                        },
                        shared.ATYP_IPV6 => {
                            self.reply_addr_len = 16;
                            self.setRead(self.reply_addr_len + 2);
                            self.phase = .read_reply_bound;
                        },
                        shared.ATYP_DOMAIN => {
                            self.setRead(1);
                            self.phase = .read_reply_domain_len;
                        },
                        else => return error.UnsupportedSocks5Atyp,
                    }
                },
                .read_reply_domain_len => {
                    if (!try self.fillRead()) return .pending;
                    if (self.read_buf[0] == 0) return error.InvalidHostName;
                    self.reply_addr_len = self.read_buf[0];
                    self.setRead(self.reply_addr_len + 2);
                    self.phase = .read_reply_bound;
                },
                .read_reply_bound => {
                    if (!try self.fillRead()) return .pending;
                    self.phase = .connected;
                    self.wait = .none;
                    return .connected;
                },
                .connected => return .connected,
            }
        }
    }

    /// Decode the completed reply. Domain replies use the configured bootstrap resolver.
    pub fn boundAddress(self: *const AsyncNegotiation, allocator: std.mem.Allocator) !dns_resolve.Address {
        if (self.phase != .connected) return error.InvalidState;
        const port = std.mem.readInt(u16, self.read_buf[self.reply_addr_len..][0..2], .big);
        return switch (self.reply_atyp) {
            shared.ATYP_IPV4 => dns_resolve.initIp4(self.read_buf[0..4].*, port),
            shared.ATYP_IPV6 => dns_resolve.initIp6(self.read_buf[0..16].*, port, 0, 0),
            shared.ATYP_DOMAIN => if (self.proxy.resolver) |resolver|
                resolver.resolve(self.read_buf[0..self.reply_addr_len], port, allocator)
            else
                dns_resolve.resolveAddressBlocking(self.read_buf[0..self.reply_addr_len], port),
            else => error.UnsupportedSocks5Atyp,
        };
    }

    fn setWriteLen(self: *AsyncNegotiation, len: usize) void {
        std.debug.assert(len <= self.write_buf.len);
        self.write_off = 0;
        self.write_len = len;
        self.wait = .write;
    }

    fn setRead(self: *AsyncNegotiation, len: usize) void {
        std.debug.assert(len <= self.read_buf.len);
        self.read_off = 0;
        self.read_len = len;
        self.wait = .read;
    }

    fn flushWrite(self: *AsyncNegotiation) !bool {
        const fd = self.sockfd orelse return error.InvalidState;
        while (self.write_off < self.write_len) {
            const n = compat_net.send(fd, self.write_buf[self.write_off..self.write_len], 0) catch |err| {
                if (err == error.WouldBlock) {
                    self.wait = .write;
                    return false;
                }
                if (err == error.Interrupted) continue;
                return err;
            };
            if (n == 0) return error.ConnectionClosed;
            self.write_off += n;
        }
        return true;
    }

    fn fillRead(self: *AsyncNegotiation) !bool {
        const fd = self.sockfd orelse return error.InvalidState;
        while (self.read_off < self.read_len) {
            const n = compat_net.recv(fd, self.read_buf[self.read_off..self.read_len], 0) catch |err| {
                if (err == error.WouldBlock) {
                    self.wait = .read;
                    return false;
                }
                if (err == error.Interrupted) continue;
                return err;
            };
            if (n == 0) return error.EndOfStream;
            self.read_off += n;
        }
        return true;
    }
};
