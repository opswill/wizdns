// Cross-platform socket creation, options and lifecycle.

const std = @import("std");
const compat_atomic = @import("atomic.zig");
const builtin = @import("builtin");
const wsa = @import("winsock.zig");
const windows_handles = struct {
    extern "kernel32" fn SetHandleInformation(handle: *anyopaque, mask: u32, flags: u32) callconv(.winapi) i32;
};

pub const ResourceStats = struct {
    process_fd_quota_exceeded_total: u64 = 0,
    system_fd_quota_exceeded_total: u64 = 0,
    system_resources_total: u64 = 0,
    reuseport_enabled_total: u64 = 0,
    reuseport_unsupported_total: u64 = 0,
    reuseport_failed_total: u64 = 0,
};

var process_fd_quota_exceeded_total: compat_atomic.Value(u64) = compat_atomic.Value(u64).init(0);
var system_fd_quota_exceeded_total: compat_atomic.Value(u64) = compat_atomic.Value(u64).init(0);
var system_resources_total: compat_atomic.Value(u64) = compat_atomic.Value(u64).init(0);
var reuseport_enabled_total: compat_atomic.Value(u64) = compat_atomic.Value(u64).init(0);
var reuseport_unsupported_total: compat_atomic.Value(u64) = compat_atomic.Value(u64).init(0);
var reuseport_failed_total: compat_atomic.Value(u64) = compat_atomic.Value(u64).init(0);

fn noteResourceError(err: anyerror) void {
    switch (err) {
        error.ProcessFdQuotaExceeded => _ = process_fd_quota_exceeded_total.fetchAdd(1, .monotonic),
        error.SystemFdQuotaExceeded => _ = system_fd_quota_exceeded_total.fetchAdd(1, .monotonic),
        error.SystemResources => _ = system_resources_total.fetchAdd(1, .monotonic),
        else => {},
    }
}

pub fn resourceStats() ResourceStats {
    return .{
        .process_fd_quota_exceeded_total = process_fd_quota_exceeded_total.load(.monotonic),
        .system_fd_quota_exceeded_total = system_fd_quota_exceeded_total.load(.monotonic),
        .system_resources_total = system_resources_total.load(.monotonic),
        .reuseport_enabled_total = reuseport_enabled_total.load(.monotonic),
        .reuseport_unsupported_total = reuseport_unsupported_total.load(.monotonic),
        .reuseport_failed_total = reuseport_failed_total.load(.monotonic),
    };
}

pub fn checkConnectErrorCode(code: i32) !void {
    if (code == 0) return;

    if (builtin.os.tag == .windows) {
        const wsa_err: wsa.WinsockError = @fromBackingInt(code);
        switch (wsa_err) {
            .ECONNREFUSED => return error.ConnectionRefused,
            .ETIMEDOUT => return error.Timeout,
            .ENETUNREACH => return error.NetworkUnreachable,
            .EHOSTUNREACH => return error.HostUnreachable,
            .EADDRNOTAVAIL => return error.AddressNotAvailable,
            .EACCES => return error.AccessDenied,
            .EINTR => return error.Interrupted,
            .EINPROGRESS, .EWOULDBLOCK => return error.WouldBlock,
            else => return error.ConnectFailed,
        }
    }

    const raw = std.math.cast(@typeInfo(std.posix.E).@"enum".tag_type, code) orelse return error.ConnectFailed;
    const e: std.posix.E = @fromBackingInt(raw);
    switch (e) {
        .CONNREFUSED => return error.ConnectionRefused,
        .TIMEDOUT => return error.Timeout,
        .NETUNREACH => return error.NetworkUnreachable,
        .HOSTUNREACH => return error.HostUnreachable,
        .ADDRNOTAVAIL => return error.AddressNotAvailable,
        .ACCES => return error.AccessDenied,
        .INTR => return error.Interrupted,
        .INPROGRESS, .AGAIN => return error.WouldBlock,
        else => return error.ConnectFailed,
    }
}

pub const socket_t = if (builtin.os.tag == .windows) wsa.SOCKET else std.posix.socket_t;
pub const socklen_t = if (builtin.os.tag == .windows) wsa.socklen_t else std.posix.socklen_t;

pub const AF = if (builtin.os.tag == .windows)
    struct {
        pub const INET = wsa.AF.INET;
        pub const INET6 = wsa.AF.INET6;
    }
else
    struct {
        pub const INET = std.posix.AF.INET;
        pub const INET6 = std.posix.AF.INET6;
    };

pub const SOCK = if (builtin.os.tag == .windows)
    struct {
        pub const STREAM = wsa.SOCK.STREAM;
        pub const DGRAM = wsa.SOCK.DGRAM;
        pub const NONBLOCK = 0; // Windows sets nonblocking mode with ioctlsocket.
        pub const CLOEXEC = 0;
    }
else
    struct {
        pub const STREAM = std.posix.SOCK.STREAM;
        pub const DGRAM = std.posix.SOCK.DGRAM;
        // Darwin constants are Zig shim flags, not flags accepted by libc socket().
        pub const NONBLOCK = if (builtin.os.tag.isDarwin()) 0 else std.posix.SOCK.NONBLOCK;
        pub const CLOEXEC = if (!builtin.os.tag.isDarwin() and @hasDecl(std.posix.SOCK, "CLOEXEC")) std.posix.SOCK.CLOEXEC else 0;
    };

pub const IPPROTO = if (builtin.os.tag == .windows)
    struct {
        pub const TCP = wsa.IPPROTO.TCP;
        pub const UDP = wsa.IPPROTO.UDP;
    }
else
    struct {
        pub const TCP = std.posix.IPPROTO.TCP;
        pub const UDP = std.posix.IPPROTO.UDP;
    };

pub const TCP = struct {
    pub const NODELAY: u32 = 1;
};

pub const SOL = if (builtin.os.tag == .windows)
    struct {
        pub const SOCKET = wsa.SOL.SOCKET;
    }
else
    struct {
        pub const SOCKET = std.posix.SOL.SOCKET;
    };

pub const SO = if (builtin.os.tag == .windows)
    struct {
        pub const RCVBUF = wsa.SO.RCVBUF;
        pub const SNDBUF = wsa.SO.SNDBUF;
        pub const RCVTIMEO = wsa.SO.RCVTIMEO;
        pub const SNDTIMEO = wsa.SO.SNDTIMEO;
        pub const ERROR = wsa.SO.ERROR;
        pub const REUSEADDR = wsa.SO.REUSEADDR;
        // Winsock2.h defines SO_EXCLUSIVEADDRUSE as the bitwise complement of SO_REUSEADDR.
        pub const EXCLUSIVEADDRUSE: u32 = ~@as(u32, wsa.SO.REUSEADDR);
    }
else
    struct {
        pub const RCVBUF = std.posix.SO.RCVBUF;
        pub const SNDBUF = std.posix.SO.SNDBUF;
        pub const RCVTIMEO = std.posix.SO.RCVTIMEO;
        pub const SNDTIMEO = std.posix.SO.SNDTIMEO;
        pub const ERROR = std.posix.SO.ERROR;
        pub const REUSEADDR = std.posix.SO.REUSEADDR;
        pub const REUSEPORT = if (builtin.os.tag == .freebsd and @hasDecl(std.posix.SO, "REUSEPORT_LB"))
            std.posix.SO.REUSEPORT_LB
        else
            std.posix.SO.REUSEPORT;
    };

/// True when the OS kernel distributes unicast UDP datagrams across multiple
/// sockets bound to the same address/port with SO_REUSEPORT.
/// Linux (SO_REUSEPORT) and FreeBSD (SO_REUSEPORT_LB) provide 4-tuple hash LB;
/// macOS/Darwin and Windows do not.
pub fn supportsUdpReusePortLoadBalance() bool {
    return builtin.os.tag == .linux or builtin.os.tag == .freebsd;
}

/// Prevents other sockets from hijacking the bound address on Windows; POSIX sockets are exclusive by default.
pub fn setExclusiveAddressUse(sockfd: socket_t) !void {
    if (builtin.os.tag == .windows) {
        const enabled: i32 = 1;
        try setsockopt(sockfd, SOL.SOCKET, SO.EXCLUSIVEADDRUSE, std.mem.asBytes(&enabled));
    }
}

/// Enables or disables SO_REUSEADDR on the socket.
pub fn setReuseAddr(sockfd: socket_t, enabled: bool) !void {
    const val: i32 = if (enabled) 1 else 0;
    try setsockopt(sockfd, SOL.SOCKET, SO.REUSEADDR, std.mem.asBytes(&val));
}

pub const SocketFeatureProbe = enum {
    enabled,
    unsupported,
    failed,
};

pub const sockaddr = if (builtin.os.tag == .windows)
    wsa.sockaddr
else
    std.posix.sockaddr;

pub const sockaddr_storage = if (builtin.os.tag == .windows)
    wsa.sockaddr.storage
else
    std.posix.sockaddr.storage;

pub const sockaddr_in = if (builtin.os.tag == .windows)
    wsa.sockaddr.in
else
    std.posix.sockaddr.in;

pub const sockaddr_in6 = if (builtin.os.tag == .windows)
    wsa.sockaddr.in6
else
    std.posix.sockaddr.in6;

pub const timeval = if (builtin.os.tag == .windows)
    wsa.timeval
else
    std.posix.timeval;

pub fn setRecvTimeoutMs(sockfd: socket_t, timeout_ms: u64) !void {
    try setTimeoutMs(sockfd, SO.RCVTIMEO, timeout_ms);
}

pub fn setSendTimeoutMs(sockfd: socket_t, timeout_ms: u64) !void {
    try setTimeoutMs(sockfd, SO.SNDTIMEO, timeout_ms);
}

// Zero clears the timeout. Winsock takes milliseconds, POSIX takes a timeval.
fn setTimeoutMs(sockfd: socket_t, comptime option: u32, timeout_ms: u64) !void {
    if (builtin.os.tag == .windows) {
        const ms: u32 = @intCast(@min(timeout_ms, std.math.maxInt(i32)));
        if (wsa.setsockopt(sockfd, SOL.SOCKET, option, @ptrCast(&ms), @sizeOf(u32)) == wsa.SOCKET_ERROR) {
            return error.SetSockOptFailed;
        }
        return;
    }

    const tv = timeval{
        .sec = @intCast(@min(timeout_ms / 1000, std.math.maxInt(@FieldType(timeval, "sec")))),
        .usec = @intCast((timeout_ms % 1000) * 1000),
    };
    try std.posix.setsockopt(sockfd, SOL.SOCKET, option, std.mem.asBytes(&tv));
}

const MIN_BUFFER_STEP_BYTES: usize = 512 * 1024;
const SO_SNDBUFFORCE: ?u32 = if (builtin.os.tag == .linux)
    (if (@hasDecl(std.posix.SO, "SNDBUFFORCE")) std.posix.SO.SNDBUFFORCE else 32)
else
    null;
const SO_RCVBUFFORCE: ?u32 = if (builtin.os.tag == .linux)
    (if (@hasDecl(std.posix.SO, "RCVBUFFORCE")) std.posix.SO.RCVBUFFORCE else 33)
else
    null;

fn trySetBufferOptRaw(sockfd: socket_t, optname: u32, size_bytes: usize) enum { ok, retryable, fatal } {
    const clamped: i32 = if (size_bytes > std.math.maxInt(i32))
        std.math.maxInt(i32)
    else
        @intCast(size_bytes);
    const optval = std.mem.asBytes(&clamped);
    if (builtin.os.tag == .windows) {
        const rc = wsa.setsockopt(
            sockfd,
            @intCast(SOL.SOCKET),
            @bitCast(optname),
            optval.ptr,
            @intCast(optval.len),
        );
        if (rc == 0) return .ok;
        const wsa_err = wsa.lastError();
        if (wsa_err == .ENOBUFS or wsa_err == .EINVAL) return .retryable;
        return .fatal;
    } else {
        const rc = std.posix.system.setsockopt(sockfd, @intCast(SOL.SOCKET), @intCast(optname), optval.ptr, @intCast(optval.len));
        const e = std.posix.errno(rc);
        return switch (e) {
            .SUCCESS => .ok,
            .NOBUFS, .NOMEM => .retryable,
            else => .fatal,
        };
    }
}

fn setSocketBufferBytes(sockfd: socket_t, optname: u32, force_optname: ?u32, size_bytes: usize) !void {
    if (size_bytes == 0) return;

    if (force_optname) |force_opt| {
        if (trySetBufferOptRaw(sockfd, force_opt, size_bytes) == .ok) return;
    }

    var candidate: usize = @min(size_bytes, @as(usize, std.math.maxInt(i32)));
    while (true) {
        switch (trySetBufferOptRaw(sockfd, optname, candidate)) {
            .ok => return,
            .retryable => {
                const next = candidate / 2;
                if (next < MIN_BUFFER_STEP_BYTES) {
                    noteResourceError(error.SystemResources);
                    return error.SystemResources;
                }
                candidate = next;
            },
            .fatal => return error.SetSockOptFailed,
        }
    }
}

fn getSocketBufferBytes(sockfd: socket_t, optname: u32) !usize {
    var raw: i32 = 0;
    var len: socklen_t = @sizeOf(i32);
    try getsockopt(sockfd, SOL.SOCKET, optname, std.mem.asBytes(&raw), &len);
    if (raw <= 0) return 0;
    const bytes: usize = @intCast(raw);
    // Linux doubles SO_RCVBUF/SO_SNDBUF internally for sk_buff accounting; normalize to effective bytes.
    return if (builtin.os.tag == .linux) bytes / 2 else bytes;
}

/// Linux may deny SO_RCVBUFFORCE to unprivileged callers.
pub fn setRecvBufferBytes(sockfd: socket_t, size_bytes: usize) !void {
    try setSocketBufferBytes(sockfd, SO.RCVBUF, SO_RCVBUFFORCE, size_bytes);
}

/// Linux may deny SO_SNDBUFFORCE to unprivileged callers.
pub fn setSendBufferBytes(sockfd: socket_t, size_bytes: usize) !void {
    try setSocketBufferBytes(sockfd, SO.SNDBUF, SO_SNDBUFFORCE, size_bytes);
}

pub fn getRecvBufferBytes(sockfd: socket_t) !usize {
    return getSocketBufferBytes(sockfd, SO.RCVBUF);
}

pub fn getSendBufferBytes(sockfd: socket_t) !usize {
    return getSocketBufferBytes(sockfd, SO.SNDBUF);
}

fn mapSocketCreateError(err: anytype) anyerror {
    if (builtin.os.tag == .windows) {
        return switch (err) {
            .EMFILE => blk: {
                noteResourceError(error.ProcessFdQuotaExceeded);
                break :blk error.ProcessFdQuotaExceeded;
            },
            .ENOBUFS => blk: {
                noteResourceError(error.SystemResources);
                break :blk error.SystemResources;
            },
            .EAFNOSUPPORT => error.AddressFamilyNotSupported,
            .PROTONOSUPPORT, .PROTOTYPE => error.ProtocolNotSupported,
            .EACCES => error.AccessDenied,
            .EINVAL => error.InvalidArgument,
            else => error.SocketFailed,
        };
    }

    return switch (err) {
        .MFILE => blk: {
            noteResourceError(error.ProcessFdQuotaExceeded);
            break :blk error.ProcessFdQuotaExceeded;
        },
        .NFILE => blk: {
            noteResourceError(error.SystemFdQuotaExceeded);
            break :blk error.SystemFdQuotaExceeded;
        },
        .NOBUFS, .NOMEM => blk: {
            noteResourceError(error.SystemResources);
            break :blk error.SystemResources;
        },
        .AFNOSUPPORT => error.AddressFamilyNotSupported,
        .PROTONOSUPPORT, .PROTOTYPE => error.ProtocolNotSupported,
        .ACCES, .PERM => error.AccessDenied,
        .INVAL => error.InvalidArgument,
        else => error.SocketFailed,
    };
}

fn mapAcceptError(err: anytype) anyerror {
    if (builtin.os.tag == .windows) {
        if (err == .EWOULDBLOCK) return error.WouldBlock;
        if (err == .EINTR) return error.Interrupted;
        if (err == .ECONNABORTED) return error.ConnectionAborted;
        if (err == .EMFILE) {
            noteResourceError(error.ProcessFdQuotaExceeded);
            return error.ProcessFdQuotaExceeded;
        }
        if (err == .ENOBUFS) {
            noteResourceError(error.SystemResources);
            return error.SystemResources;
        }
        return error.AcceptFailed;
    }

    if (err == .AGAIN) return error.WouldBlock;
    if (err == .INTR) return error.Interrupted;
    if (err == .CONNABORTED) return error.ConnectionAborted;
    if (err == .MFILE) {
        noteResourceError(error.ProcessFdQuotaExceeded);
        return error.ProcessFdQuotaExceeded;
    }
    if (err == .NFILE) {
        noteResourceError(error.SystemFdQuotaExceeded);
        return error.SystemFdQuotaExceeded;
    }
    if (err == .NOBUFS or err == .NOMEM) {
        noteResourceError(error.SystemResources);
        return error.SystemResources;
    }
    return error.AcceptFailed;
}

pub fn socket(domain: u32, socket_type: u32, protocol: u32) !socket_t {
    return socketWithOptions(domain, socket_type, protocol, .{});
}

pub const SocketOptions = struct {
    nonblocking: bool = false,
    close_on_exec: bool = true,
};

pub fn socketNonBlockingCloseOnExec(domain: u32, socket_type: u32, protocol: u32) !socket_t {
    return socketWithOptions(domain, socket_type, protocol, .{ .nonblocking = true, .close_on_exec = true });
}

pub fn socketWithOptions(domain: u32, socket_type: u32, protocol: u32, options: SocketOptions) !socket_t {
    if (builtin.os.tag == .windows) {
        const sock = wsa.WSASocketW(
            @intCast(domain),
            @intCast(socket_type),
            @intCast(protocol),
            null,
            0,
            wsa.WSA_FLAG_OVERLAPPED | (if (options.close_on_exec) wsa.WSA_FLAG_NO_HANDLE_INHERIT else @as(u32, 0)),
        );
        if (sock == wsa.INVALID_SOCKET) {
            return mapSocketCreateError(wsa.lastError());
        }
        errdefer close(sock);
        if (socket_type == SOCK.DGRAM) {
            // Suppress Windows ICMP Port Unreachable WSAECONNRESET on unconnected UDP sockets.
            var disable_connreset: std.os.windows.BOOL = .FALSE;
            var bytes_returned: std.os.windows.DWORD = 0;
            _ = wsa.WSAIoctl(
                sock,
                wsa.SIO_UDP_CONNRESET,
                &disable_connreset,
                @sizeOf(std.os.windows.BOOL),
                null,
                0,
                &bytes_returned,
                null,
                null,
            );
        }
        if (options.nonblocking) try setNonBlocking(sock, true);
        return sock;
    } else {
        var type_flags = socket_type;
        if (options.nonblocking) type_flags |= SOCK.NONBLOCK;
        if (options.close_on_exec and SOCK.CLOEXEC != 0) type_flags |= SOCK.CLOEXEC;

        const rc = std.posix.system.socket(domain, type_flags, protocol);
        if (rc < 0) {
            return mapSocketCreateError(std.posix.errno(rc));
        }
        const fd: socket_t = @intCast(rc);
        errdefer close(fd);
        if (options.close_on_exec and SOCK.CLOEXEC == 0) try setCloseOnExec(fd, true);
        if (options.nonblocking and SOCK.NONBLOCK == 0) try setNonBlocking(fd, true);
        return fd;
    }
}

/// Winsock also reports occupied or excluded ports as AccessDenied.
/// Use only for candidate selection or diagnosing an expected bind conflict.
pub fn isBindConflict(err: anyerror) bool {
    return err == error.AddressInUse or (builtin.os.tag == .windows and err == error.AccessDenied);
}

pub fn bind(sockfd: socket_t, addr: *const sockaddr, addrlen: socklen_t) !void {
    if (builtin.os.tag == .windows) {
        const rc = wsa.bind(sockfd, addr, addrlen);
        if (rc != 0) {
            const wsa_err = wsa.lastError();
            switch (wsa_err) {
                .EADDRINUSE => return error.AddressInUse,
                .EACCES => return error.AccessDenied,
                .EADDRNOTAVAIL => return error.AddressNotAvailable,
                .EAFNOSUPPORT => return error.AddressFamilyNotSupported,
                .EINVAL => return error.InvalidArgument,
                .EINTR => return error.Interrupted,
                else => return error.BindFailed,
            }
        }
    } else {
        const rc = std.posix.system.bind(sockfd, addr, addrlen);
        const e = std.posix.errno(rc);
        if (e != .SUCCESS) {
            switch (e) {
                .ADDRINUSE => return error.AddressInUse,
                .ACCES => return error.AccessDenied,
                .ADDRNOTAVAIL => return error.AddressNotAvailable,
                .AFNOSUPPORT => return error.AddressFamilyNotSupported,
                .INVAL => return error.InvalidArgument,
                .INTR => return error.Interrupted,
                else => return error.BindFailed,
            }
        }
    }
}

pub fn listen(sockfd: socket_t, backlog: u32) !void {
    if (builtin.os.tag == .windows) {
        const rc = wsa.listen(sockfd, @intCast(backlog));
        if (rc != 0) {
            return error.ListenFailed;
        }
    } else {
        const rc = std.posix.system.listen(sockfd, @intCast(backlog));
        if (std.posix.errno(rc) != .SUCCESS) return error.ListenFailed;
    }
}

pub fn accept(sockfd: socket_t, addr: ?*sockaddr, addrlen: ?*socklen_t) !socket_t {
    return acceptWithOptions(sockfd, addr, addrlen, .{});
}

pub fn acceptNonBlockingCloseOnExec(sockfd: socket_t, addr: ?*sockaddr, addrlen: ?*socklen_t) !socket_t {
    return acceptWithOptions(sockfd, addr, addrlen, .{ .nonblocking = true, .close_on_exec = true });
}

pub fn acceptWithOptions(sockfd: socket_t, addr: ?*sockaddr, addrlen: ?*socklen_t, options: SocketOptions) !socket_t {
    if (builtin.os.tag == .windows) {
        const new_sockfd = wsa.accept(sockfd, addr, addrlen);
        if (new_sockfd == wsa.INVALID_SOCKET) {
            return mapAcceptError(wsa.lastError());
        }
        errdefer close(new_sockfd);
        try setCloseOnExec(new_sockfd, options.close_on_exec);
        try setNonBlocking(new_sockfd, options.nonblocking);
        return new_sockfd;
    } else {
        const rc = if (builtin.os.tag == .linux) blk: {
            var flags: u32 = 0;
            if (options.nonblocking) flags |= SOCK.NONBLOCK;
            if (options.close_on_exec and SOCK.CLOEXEC != 0) flags |= SOCK.CLOEXEC;
            break :blk std.c.accept4(sockfd, addr, addrlen, flags);
        } else std.posix.system.accept(sockfd, addr, addrlen);
        if (rc < 0) {
            return mapAcceptError(std.posix.errno(rc));
        }
        const fd: socket_t = @intCast(rc);
        errdefer close(fd);
        if (builtin.os.tag != .linux) {
            try setCloseOnExec(fd, options.close_on_exec);
            try setNonBlocking(fd, options.nonblocking);
        } else if (options.close_on_exec and SOCK.CLOEXEC == 0) {
            try setCloseOnExec(fd, true);
        }
        return fd;
    }
}

/// Windows uses the inverse handle inheritance flag.
pub fn setCloseOnExec(sockfd: socket_t, enabled: bool) !void {
    if (builtin.os.tag == .windows) {
        if (windows_handles.SetHandleInformation(@ptrFromInt(sockfd), 1, if (enabled) 0 else 1) == 0) return error.SetCloseOnExecFailed;
        return;
    }

    const get_rc: isize = while (true) {
        const rc = std.posix.system.fcntl(sockfd, std.posix.F.GETFD, @as(c_int, 0));
        if (rc >= 0) break rc;
        if (std.posix.errno(rc) == .INTR) continue;
        return error.SetCloseOnExecFailed;
    };
    const flags: usize = @intCast(get_rc);
    const cloexec_flag: usize = @intCast(std.posix.FD_CLOEXEC);
    const new_flags: usize = if (enabled) (flags | cloexec_flag) else (flags & ~cloexec_flag);
    while (true) {
        const rc = std.posix.system.fcntl(sockfd, std.posix.F.SETFD, @as(c_int, @intCast(new_flags)));
        if (rc >= 0) return;
        if (std.posix.errno(rc) == .INTR) continue;
        return error.SetCloseOnExecFailed;
    }
}

pub fn setNonBlocking(sockfd: socket_t, enabled: bool) !void {
    if (builtin.os.tag == .windows) {
        var mode: u32 = if (enabled) 1 else 0;
        const rc = wsa.ioctlsocket(sockfd, wsa.FIONBIO, &mode);
        if (rc != 0) return error.SetNonBlockingFailed;
        return;
    }

    const get_rc: isize = while (true) {
        const rc = std.posix.system.fcntl(sockfd, std.posix.F.GETFL, @as(c_int, 0));
        if (rc >= 0) break rc;
        if (std.posix.errno(rc) == .INTR) continue;
        return error.SetNonBlockingFailed;
    };
    const flags: usize = @intCast(get_rc);
    const nonblock_flag: usize = @backingInt(std.posix.O{ .NONBLOCK = true });

    const new_flags: usize = if (enabled) (flags | nonblock_flag) else (flags & ~nonblock_flag);
    const set_rc: isize = while (true) {
        const rc = std.posix.system.fcntl(sockfd, std.posix.F.SETFL, @as(c_int, @intCast(new_flags)));
        if (rc >= 0) break rc;
        if (std.posix.errno(rc) == .INTR) continue;
        return error.SetNonBlockingFailed;
    };
    _ = set_rc;
}

pub fn connect(sockfd: socket_t, addr: *const sockaddr, addrlen: socklen_t) !void {
    if (builtin.os.tag == .windows) {
        const rc = wsa.connect(sockfd, addr, addrlen);
        if (rc != 0) {
            const wsa_err = wsa.lastError();
            if (wsa_err == .EWOULDBLOCK or wsa_err == .EINPROGRESS) {
                return error.WouldBlock;
            }
            return checkConnectErrorCode(@as(i32, @backingInt(wsa_err)));
        }
    } else {
        const rc = std.posix.system.connect(sockfd, addr, addrlen);
        const e = std.posix.errno(rc);
        if (e != .SUCCESS) {
            if (e == .INPROGRESS or e == .AGAIN) return error.WouldBlock;
            if (e == .INTR) return error.Interrupted;
            return checkConnectErrorCode(@intCast(@backingInt(e)));
        }
    }
}

pub fn close(sockfd: socket_t) void {
    if (builtin.os.tag == .windows) {
        _ = wsa.closesocket(sockfd);
    } else {
        _ = std.posix.system.close(sockfd);
    }
}

pub fn setsockopt(sockfd: socket_t, level: u32, optname: u32, optval: []const u8) !void {
    if (builtin.os.tag == .windows) {
        const rc = wsa.setsockopt(
            sockfd,
            @intCast(level),
            @bitCast(optname),
            optval.ptr,
            @intCast(optval.len),
        );
        if (rc != 0) {
            const wsa_err = wsa.lastError();
            if (wsa_err == .ENOBUFS) {
                noteResourceError(error.SystemResources);
                return error.SystemResources;
            }
            return error.SetSockOptFailed;
        }
    } else {
        const rc = std.posix.system.setsockopt(sockfd, @intCast(level), @intCast(optname), optval.ptr, @intCast(optval.len));
        const e = std.posix.errno(rc);
        if (e != .SUCCESS) {
            if (e == .NOBUFS or e == .NOMEM) {
                noteResourceError(error.SystemResources);
                return error.SystemResources;
            }
            return error.SetSockOptFailed;
        }
    }
}

pub fn enableReusePort(sockfd: socket_t) SocketFeatureProbe {
    if (builtin.os.tag == .windows) {
        _ = reuseport_unsupported_total.fetchAdd(1, .monotonic);
        return .unsupported;
    }

    var flag: i32 = 1;
    return probeSocketOption(sockfd, SOL.SOCKET, SO.REUSEPORT, std.mem.asBytes(&flag), &reuseport_enabled_total, &reuseport_unsupported_total, &reuseport_failed_total);
}

fn probeSocketOption(
    sockfd: socket_t,
    level: u32,
    optname: u32,
    optval: []const u8,
    enabled_counter: *compat_atomic.Value(u64),
    unsupported_counter: *compat_atomic.Value(u64),
    failed_counter: *compat_atomic.Value(u64),
) SocketFeatureProbe {
    const rc = std.posix.system.setsockopt(sockfd, @intCast(level), @intCast(optname), optval.ptr, @intCast(optval.len));
    const e = std.posix.errno(rc);
    switch (e) {
        .SUCCESS => {
            _ = enabled_counter.fetchAdd(1, .monotonic);
            return .enabled;
        },
        .NOPROTOOPT, .OPNOTSUPP, .PROTONOSUPPORT => {
            _ = unsupported_counter.fetchAdd(1, .monotonic);
            return .unsupported;
        },
        else => {
            if (e == .NOBUFS or e == .NOMEM) noteResourceError(error.SystemResources);
            _ = failed_counter.fetchAdd(1, .monotonic);
            return .failed;
        },
    }
}

pub fn getsockopt(sockfd: socket_t, level: u32, optname: u32, optval: []u8, optlen: *socklen_t) !void {
    if (builtin.os.tag == .windows) {
        const rc = wsa.getsockopt(
            sockfd,
            @intCast(level),
            @bitCast(optname),
            optval.ptr,
            @ptrCast(optlen),
        );
        if (rc != 0) {
            return error.GetSockOptFailed;
        }
    } else {
        const rc = std.posix.system.getsockopt(sockfd, @intCast(level), @intCast(optname), optval.ptr, @ptrCast(optlen));
        if (std.posix.errno(rc) != .SUCCESS) return error.GetSockOptFailed;
    }
}

/// Reads and clears a pending SO_ERROR on sockfd, returning 0 if none or if getsockopt fails.
pub fn clearSocketError(sockfd: socket_t) i32 {
    var err_code: i32 = 0;
    var err_len: socklen_t = @sizeOf(i32);
    getsockopt(sockfd, SOL.SOCKET, SO.ERROR, std.mem.asBytes(&err_code), &err_len) catch return 0;
    return err_code;
}

pub fn getsockname(sockfd: socket_t, addr: *sockaddr, addrlen: *socklen_t) !void {
    if (builtin.os.tag == .windows) {
        const rc = wsa.getsockname(sockfd, addr, @ptrCast(addrlen));
        if (rc != 0) {
            return error.GetSockNameFailed;
        }
    } else {
        const rc = std.posix.system.getsockname(sockfd, addr, @ptrCast(addrlen));
        if (std.posix.errno(rc) != .SUCCESS) return error.GetSockNameFailed;
    }
}

/// Nagle can delay small DNS responses split across TLS writes.
pub fn setTcpNoDelay(sockfd: socket_t, enabled: bool) !void {
    var flag: i32 = if (enabled) 1 else 0;
    try setsockopt(sockfd, @intCast(IPPROTO.TCP), TCP.NODELAY, std.mem.asBytes(&flag));
}

pub fn getpeername(sockfd: socket_t, addr: *sockaddr, addrlen: *socklen_t) !void {
    if (builtin.os.tag == .windows) {
        const rc = wsa.getpeername(sockfd, addr, @ptrCast(addrlen));
        if (rc != 0) {
            return error.GetPeerNameFailed;
        }
    } else {
        const rc = std.posix.system.getpeername(sockfd, addr, @ptrCast(addrlen));
        if (std.posix.errno(rc) != .SUCCESS) return error.GetPeerNameFailed;
    }
}

pub const LastErrorKind = enum {
    none,
    reset,
    pipe,
    would_block,
    interrupted,
    other,
};

/// Returns the normalized thread-local socket I/O error without exposing platform errno types.
pub fn lastErrorKind() LastErrorKind {
    if (builtin.os.tag == .windows) {
        return switch (wsa.lastError()) {
            .SUCCESS => .none,
            .ECONNRESET, .ECONNABORTED => .reset,
            .ESHUTDOWN => .pipe,
            .EWOULDBLOCK, .EINPROGRESS => .would_block,
            .EINTR => .interrupted,
            else => .other,
        };
    }
    const raw = std.c._errno().*;
    if (raw == 0) return .none;
    const tag_raw = std.math.cast(@typeInfo(std.posix.E).@"enum".tag_type, raw) orelse return .other;
    return switch (@as(std.posix.E, @fromBackingInt(tag_raw))) {
        .SUCCESS => .none,
        .CONNRESET, .CONNABORTED => .reset,
        .PIPE => .pipe,
        .AGAIN, .INPROGRESS => .would_block,
        .INTR => .interrupted,
        else => .other,
    };
}

/// Maps thread-local socket error to POSIX E for internal compat callers.
pub fn errno(rc: anytype) std.posix.E {
    if (builtin.os.tag == .windows) {
        return switch (wsa.lastError()) {
            .SUCCESS => .SUCCESS,
            .EINTR => .INTR,
            .EINPROGRESS => .INPROGRESS,
            .EWOULDBLOCK => .AGAIN,
            .ECONNRESET => .CONNRESET,
            .ECONNREFUSED => .CONNREFUSED,
            .ETIMEDOUT => .TIMEDOUT,
            .ENETUNREACH => .NETUNREACH,
            .EHOSTUNREACH => .HOSTUNREACH,
            .EADDRNOTAVAIL => .ADDRNOTAVAIL,
            .EACCES => .ACCES,
            else => .IO,
        };
    } else {
        return std.posix.errno(rc);
    }
}
