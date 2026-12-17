// Windows Winsock 初始化封装（WSAStartup/WSACleanup）
//
// 说明：
// - Windows 上使用任何 Winsock API（socket/connect/send/recv/poll 等）前都必须调用 WSAStartup。
// - 为了保持 Platform 层一致性，这里提供一个跨平台的 init/deinit：非 Windows 平台为 no-op。
// - 该模块只负责初始化/反初始化，不引入上层依赖。

const std = @import("std");
const builtin = @import("builtin");
const console = @import("console.zig");

const windows = std.os.windows;

// 说明：Zig 0.16 的 std.os.windows.ws2_32 仅保留常量与基础类型，
// 不再暴露 Winsock 函数与部分类型；这里补齐缺失定义，并复用标准库常量。
const ws2_32 = std.os.windows.ws2_32;

pub const socklen_t = ws2_32.socklen_t;
pub const sockaddr = ws2_32.sockaddr;
pub const timeval = ws2_32.timeval;
pub const AF = ws2_32.AF;
pub const SOCK = ws2_32.SOCK;
pub const SOL = ws2_32.SOL;
pub const SO = ws2_32.SO;
pub const IPPROTO = ws2_32.IPPROTO;

pub const SOCKET = windows.ULONG_PTR;
pub const INVALID_SOCKET: SOCKET = std.math.maxInt(SOCKET);
pub const SOCKET_ERROR: i32 = -1;

pub const WSA_FLAG_OVERLAPPED: windows.DWORD = 0x01;
pub const WSA_FLAG_NO_HANDLE_INHERIT: windows.DWORD = 0x80;
pub const FIONBIO: windows.DWORD = 0x8004667E;
pub const SIO_UDP_CONNRESET: windows.DWORD = 0x9800000C;

pub const WSABUF = extern struct {
    len: windows.ULONG,
    buf: [*]u8,
};

pub const pollfd = extern struct {
    fd: SOCKET,
    events: i16,
    revents: i16,
};

pub const POLL = struct {
    // Windows WSAPoll 的事件位与 POSIX poll 不同，
    // 这里按 winsock2.h 定义提供统一常量，避免传错位导致 WSAEINVAL。
    pub const ERR: i16 = 0x0001; // POLLERR
    pub const HUP: i16 = 0x0002; // POLLHUP
    pub const NVAL: i16 = 0x0004; // POLLNVAL
    pub const OUT: i16 = 0x0010; // POLLWRNORM / POLLOUT
    pub const IN: i16 = 0x0100; // POLLRDNORM（TCP/UDP 主要可读事件）
};

pub const WinsockError = enum(c_int) {
    SUCCESS = 0,
    EINTR = 10004,
    EACCES = 10013,
    EINVAL = 10022,
    EMFILE = 10024,
    EWOULDBLOCK = 10035,
    EINPROGRESS = 10036,
    EMSGSIZE = 10040,
    EAFNOSUPPORT = 10047,
    ENOTSOCK = 10038,
    EADDRINUSE = 10048,
    EADDRNOTAVAIL = 10049,
    ENETUNREACH = 10051,
    ECONNABORTED = 10053,
    ECONNRESET = 10054,
    ENOBUFS = 10055,
    PROTONOSUPPORT = 10043,
    PROTOTYPE = 10041,
    ENOTCONN = 10057,
    ESHUTDOWN = 10058,
    ETIMEDOUT = 10060,
    ECONNREFUSED = 10061,
    EHOSTDOWN = 10064,
    EHOSTUNREACH = 10065,
    NOTINITIALISED = 10093,
    _,
};

pub const AI = struct {
    pub const NUMERICSERV: i32 = 0x0008;
};

pub const EAI = struct {
    pub const AGAIN: c_int = 11002; // WSATRY_AGAIN
    pub const FAIL: c_int = 11003; // WSANO_RECOVERY
    pub const NONAME: c_int = 11001; // WSAHOST_NOT_FOUND
    pub const NODATA: c_int = 11004; // WSANO_DATA
    pub const MEMORY: c_int = 8; // ERROR_NOT_ENOUGH_MEMORY
    pub const FAMILY: c_int = 10047; // WSAEAFNOSUPPORT
};

pub const addrinfo = extern struct {
    flags: i32,
    family: i32,
    socktype: i32,
    protocol: i32,
    addrlen: usize,
    canonname: ?[*:0]u8,
    addr: ?*sockaddr,
    next: ?*addrinfo,
};

pub const WSADATA = if (@sizeOf(usize) == 8) extern struct {
    wVersion: windows.WORD,
    wHighVersion: windows.WORD,
    iMaxSockets: windows.USHORT,
    iMaxUdpDg: windows.USHORT,
    lpVendorInfo: ?[*]u8,
    szDescription: [257]u8,
    szSystemStatus: [129]u8,
} else extern struct {
    wVersion: windows.WORD,
    wHighVersion: windows.WORD,
    szDescription: [257]u8,
    szSystemStatus: [129]u8,
    iMaxSockets: windows.USHORT,
    iMaxUdpDg: windows.USHORT,
    lpVendorInfo: ?[*]u8,
};

pub extern "ws2_32" fn WSAStartup(wVersionRequested: windows.WORD, lpWSAData: *WSADATA) callconv(.winapi) c_int;
pub extern "ws2_32" fn WSACleanup() callconv(.winapi) c_int;
pub extern "ws2_32" fn WSAGetLastError() callconv(.winapi) c_int;
pub extern "ws2_32" fn WSASocketW(
    af: c_int,
    socket_type: c_int,
    protocol: c_int,
    lpProtocolInfo: ?*anyopaque,
    g: u32,
    dwFlags: windows.DWORD,
) callconv(.winapi) SOCKET;
pub extern "ws2_32" fn bind(s: SOCKET, name: *const sockaddr, namelen: socklen_t) callconv(.winapi) c_int;
pub extern "ws2_32" fn listen(s: SOCKET, backlog: c_int) callconv(.winapi) c_int;
pub extern "ws2_32" fn accept(s: SOCKET, addr: ?*sockaddr, addrlen: ?*socklen_t) callconv(.winapi) SOCKET;
pub extern "ws2_32" fn ioctlsocket(s: SOCKET, cmd: windows.DWORD, argp: *u32) callconv(.winapi) c_int;
pub extern "ws2_32" fn WSAIoctl(
    s: SOCKET,
    dwIoControlCode: windows.DWORD,
    lpvInBuffer: ?*const anyopaque,
    cbInBuffer: windows.DWORD,
    lpvOutBuffer: ?*anyopaque,
    cbOutBuffer: windows.DWORD,
    lpcbBytesReturned: *windows.DWORD,
    lpOverlapped: ?*anyopaque,
    lpCompletionRoutine: ?*anyopaque,
) callconv(.winapi) c_int;
pub extern "ws2_32" fn connect(s: SOCKET, name: *const sockaddr, namelen: socklen_t) callconv(.winapi) c_int;
pub extern "ws2_32" fn closesocket(s: SOCKET) callconv(.winapi) c_int;
pub extern "ws2_32" fn setsockopt(s: SOCKET, level: c_int, optname: c_int, optval: [*]const u8, optlen: c_int) callconv(.winapi) c_int;
pub extern "ws2_32" fn getsockopt(s: SOCKET, level: c_int, optname: c_int, optval: [*]u8, optlen: *socklen_t) callconv(.winapi) c_int;
pub extern "ws2_32" fn getsockname(s: SOCKET, name: *sockaddr, namelen: *socklen_t) callconv(.winapi) c_int;
pub extern "ws2_32" fn getpeername(s: SOCKET, name: *sockaddr, namelen: *socklen_t) callconv(.winapi) c_int;
pub extern "ws2_32" fn send(s: SOCKET, buf: [*]const u8, len: c_int, flags: c_int) callconv(.winapi) c_int;
pub extern "ws2_32" fn recv(s: SOCKET, buf: [*]u8, len: c_int, flags: c_int) callconv(.winapi) c_int;
pub extern "ws2_32" fn sendto(
    s: SOCKET,
    buf: [*]const u8,
    len: c_int,
    flags: c_int,
    to: ?*const sockaddr,
    tolen: socklen_t,
) callconv(.winapi) c_int;
pub extern "ws2_32" fn recvfrom(
    s: SOCKET,
    buf: [*]u8,
    len: c_int,
    flags: c_int,
    from: ?*sockaddr,
    fromlen: ?*socklen_t,
) callconv(.winapi) c_int;
pub extern "ws2_32" fn getaddrinfo(
    nodename: ?[*:0]const u8,
    servname: ?[*:0]const u8,
    hints: ?*const addrinfo,
    res: ?*?*addrinfo,
) callconv(.winapi) c_int;
pub extern "ws2_32" fn freeaddrinfo(res: *addrinfo) callconv(.winapi) void;
pub extern "ws2_32" fn WSAPoll(fdArray: [*]pollfd, fds: windows.ULONG, timeout: c_int) callconv(.winapi) c_int;
pub extern "ws2_32" fn WSASendTo(
    s: SOCKET,
    lpBuffers: [*]WSABUF,
    dwBufferCount: windows.DWORD,
    lpNumberOfBytesSent: *windows.DWORD,
    dwFlags: windows.DWORD,
    to: ?*const sockaddr,
    tolen: c_int,
    lpOverlapped: ?*anyopaque,
    lpCompletionRoutine: ?*anyopaque,
) callconv(.winapi) c_int;
pub extern "ws2_32" fn WSARecvFrom(
    s: SOCKET,
    lpBuffers: [*]WSABUF,
    dwBufferCount: windows.DWORD,
    lpNumberOfBytesRecvd: *windows.DWORD,
    lpFlags: *windows.DWORD,
    from: ?*sockaddr,
    fromlen: ?*socklen_t,
    lpOverlapped: ?*anyopaque,
    lpCompletionRoutine: ?*anyopaque,
) callconv(.winapi) c_int;

pub fn lastError() WinsockError {
    return @fromBackingInt(WSAGetLastError());
}

const SCOPE = "platform.compat.winsock";

pub const InitError = error{
    WinsockInitFailed,
    WinsockVersionMismatch,
};

/// Each successful init owns one native Winsock reference and must be paired with deinit.
pub fn init() InitError!void {
    if (builtin.os.tag != .windows) return;

    const version: windows.WORD = 0x0202;
    var data: WSADATA = undefined;
    const rc = WSAStartup(version, &data);
    if (rc != 0) {
        console.print("[{s}] WSAStartup failed: rc={d}\n", .{ SCOPE, rc });
        return error.WinsockInitFailed;
    }
    if (data.wVersion != version) {
        _ = WSACleanup();
        console.print("[{s}] Winsock version mismatch: got=0x{x}, want=0x{x}\n", .{ SCOPE, data.wVersion, version });
        return error.WinsockVersionMismatch;
    }
}

pub fn deinit() void {
    if (builtin.os.tag != .windows) return;
    _ = WSACleanup();
}
