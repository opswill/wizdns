// 网络 I/O 操作的跨平台抽象层
// 封装 send、recv、sendto、recvfrom 等操作，以及阻塞等待与 deadline 计算工具。
// Linux/Windows/macOS 兼容

const std = @import("std");
const builtin = @import("builtin");
const socket_mod = @import("socket.zig");
const wsa = @import("winsock.zig");
const compat_poll = @import("poll.zig");
const compat_signal = if (builtin.os.tag == .windows)
    @import("signal_windows.zig")
else
    @import("signal.zig");
const compat_time = @import("timekit.zig");

pub const socket_t = socket_mod.socket_t;
pub const sockaddr = socket_mod.sockaddr;
pub const socklen_t = socket_mod.socklen_t;

pub const MSG = if (builtin.os.tag == .windows)
    struct {
        pub const PEEK: u32 = 0x2;
    }
else
    struct {
        pub const PEEK: u32 = std.posix.MSG.PEEK;
    };

// 说明：Windows 没有 POSIX 的 msghdr/iovec。
// 但 WSASendTo/WSARecvFrom 支持 scatter/gather（WSABUF 数组），因此我们在 compat 层提供一个
// “足够用”的 msghdr/iovec 子集来补齐 sendmsg/recvmsg。
//
// 限制：
// - 不支持 msg_control（控制消息 / ancillary data）
// - msg_flags 仅在 recvmsg 时回填 WSARecvFrom 的 flags
//
// 这样做的好处：
// - 上层如果未来需要 sendmsg/recvmsg（例如一次写多个 buffer），Windows 也能直接工作；
// - 不引入 WSARecvMsg 等扩展函数指针获取流程，降低复杂度。
pub const iovec_const_t = if (builtin.os.tag == .windows)
    struct {
        iov_base: [*]const u8,
        iov_len: usize,
    }
else
    std.posix.iovec_const;

pub const iovec_t = if (builtin.os.tag == .windows)
    struct {
        iov_base: [*]u8,
        iov_len: usize,
    }
else
    std.posix.iovec;

pub const msghdr_const_t = if (builtin.os.tag == .windows)
    struct {
        msg_name: ?*const sockaddr,
        msg_namelen: socklen_t,
        msg_iov: [*]const iovec_const_t,
        msg_iovlen: usize,
        msg_control: ?*const anyopaque,
        msg_controllen: usize,
        msg_flags: i32,
    }
else
    std.posix.msghdr_const;

pub const msghdr_t = if (builtin.os.tag == .windows)
    struct {
        msg_name: ?*sockaddr,
        msg_namelen: socklen_t,
        msg_iov: [*]iovec_t,
        msg_iovlen: usize,
        msg_control: ?*anyopaque,
        msg_controllen: usize,
        msg_flags: i32,
    }
else
    std.posix.msghdr;

pub fn makeConstIovec(bytes: []const u8) iovec_const_t {
    if (@hasField(iovec_const_t, "iov_base")) {
        return .{ .iov_base = bytes.ptr, .iov_len = bytes.len };
    }
    return .{ .base = bytes.ptr, .len = bytes.len };
}

pub fn makeIovec(bytes: []u8) iovec_t {
    if (@hasField(iovec_t, "iov_base")) {
        return .{ .iov_base = bytes.ptr, .iov_len = bytes.len };
    }
    return .{ .base = bytes.ptr, .len = bytes.len };
}

// 说明：listeners/protocol 层需要非阻塞 I/O 语义。
// 这里把 EAGAIN/EWOULDBLOCK（以及 Windows 的 WSAEWOULDBLOCK）映射为 error.WouldBlock，
// 便于上层通过 poll 等待后重试，实现“异步 + 非阻塞”。

/// connect 错误码映射复用 socket 层实现，避免重复与不一致。
pub const checkConnectErrorCode = socket_mod.checkConnectErrorCode;

fn mapPosixErrToIoError(e: anytype) anyerror {
    return switch (e) {
        // 说明：在多数平台 EWOULDBLOCK == EAGAIN，Zig 的枚举在 Linux 上只暴露 AGAIN。
        .AGAIN => error.WouldBlock,
        .INTR => error.Interrupted,
        .PIPE => error.BrokenPipe,
        .CONNRESET => error.ConnectionReset,
        .MSGSIZE => error.MessageTooLarge,
        else => error.IoFailed,
    };
}

fn mapWindowsLastErrorToIoError() anyerror {
    const wsa_err = wsa.lastError();
    return switch (wsa_err) {
        // SO_RCVTIMEO/SO_SNDTIMEO report WSAETIMEDOUT on Winsock; POSIX reports
        // EAGAIN, so normalize it to the retryable no-progress result here.
        .EWOULDBLOCK, .ETIMEDOUT => error.WouldBlock,
        .EINTR => error.Interrupted,
        .ECONNRESET => error.ConnectionReset,
        .ECONNABORTED => error.ConnectionReset,
        .EMSGSIZE => error.MessageTooLarge,
        .ESHUTDOWN => error.BrokenPipe,
        .ENOTCONN => error.BrokenPipe,
        else => error.IoFailed,
    };
}

/// 发送数据
pub fn send(sockfd: socket_t, buf: []const u8, flags: u32) !usize {
    if (builtin.os.tag == .windows) {
        const rc = wsa.send(
            sockfd,
            buf.ptr,
            @intCast(buf.len),
            @intCast(flags),
        );
        if (rc == wsa.SOCKET_ERROR) {
            return mapWindowsLastErrorToIoError();
        }
        return @intCast(rc);
    } else {
        const rc: isize = std.posix.system.send(sockfd, buf.ptr, buf.len, @intCast(flags));
        if (rc < 0) return mapPosixErrToIoError(std.posix.errno(rc));
        return @intCast(rc);
    }
}

/// 接收数据
pub fn recv(sockfd: socket_t, buf: []u8, flags: u32) !usize {
    if (builtin.os.tag == .windows) {
        const rc = wsa.recv(
            sockfd,
            buf.ptr,
            @intCast(buf.len),
            @intCast(flags),
        );
        if (rc == wsa.SOCKET_ERROR) {
            return mapWindowsLastErrorToIoError();
        }
        return @intCast(rc);
    } else {
        const rc: isize = std.posix.system.recv(sockfd, buf.ptr, buf.len, @intCast(flags));
        if (rc < 0) return mapPosixErrToIoError(std.posix.errno(rc));
        return @intCast(rc);
    }
}

/// 发送数据到指定地址（UDP）
pub fn sendto(
    sockfd: socket_t,
    buf: []const u8,
    flags: u32,
    dest_addr: ?*const sockaddr,
    addrlen: socklen_t,
) !usize {
    if (builtin.os.tag == .windows) {
        const rc = wsa.sendto(
            sockfd,
            buf.ptr,
            @intCast(buf.len),
            @intCast(flags),
            dest_addr,
            addrlen,
        );
        if (rc == wsa.SOCKET_ERROR) {
            return mapWindowsLastErrorToIoError();
        }
        return @intCast(rc);
    } else {
        const rc: isize = std.posix.system.sendto(sockfd, buf.ptr, buf.len, @intCast(flags), dest_addr, addrlen);
        if (rc < 0) return mapPosixErrToIoError(std.posix.errno(rc));
        return @intCast(rc);
    }
}

/// 从指定地址接收数据（UDP）
pub fn recvfrom(
    sockfd: socket_t,
    buf: []u8,
    flags: u32,
    src_addr: ?*sockaddr,
    addrlen: ?*socklen_t,
) !usize {
    if (builtin.os.tag == .windows) {
        const rc = wsa.recvfrom(
            sockfd,
            buf.ptr,
            @intCast(buf.len),
            @intCast(flags),
            src_addr,
            @ptrCast(addrlen),
        );
        if (rc == wsa.SOCKET_ERROR) {
            return mapWindowsLastErrorToIoError();
        }
        return @intCast(rc);
    } else {
        const rc: isize = std.posix.system.recvfrom(sockfd, buf.ptr, buf.len, @intCast(flags), src_addr, addrlen);
        if (rc < 0) return mapPosixErrToIoError(std.posix.errno(rc));
        return @intCast(rc);
    }
}

/// 发送带消息头的数据（高级 I/O）
pub fn sendmsg(sockfd: socket_t, msg: *const msghdr_const_t, flags: u32) !usize {
    if (builtin.os.tag == .windows) {
        // Windows 实现说明：
        // - 使用 WSASendTo 支持多 buffer（WSABUF[]）
        // - msg_control/msg_controllen 暂不支持（需要时可改为 WSASendMsg）
        if (msg.msg_control != null and msg.msg_controllen != 0) {
            return error.NotSupported;
        }

        // 说明：msg_name 非空时，msg_namelen 必须是有效长度。
        if (msg.msg_name != null and msg.msg_namelen == 0) {
            return error.InvalidArgument;
        }

        const wsa_mod = wsa;

        const iovlen_u32 = std.math.cast(u32, msg.msg_iovlen) orelse return error.InvalidArgument;
        if (iovlen_u32 == 0) return 0;

        // 常见 DNS 路径使用很少的 iovec；大数组走临时分配，不在 compat 层制造固定上限。
        var wsabuf_stack: [64]wsa_mod.WSABUF = undefined;
        const wsabufs = if (msg.msg_iovlen <= wsabuf_stack.len)
            wsabuf_stack[0..msg.msg_iovlen]
        else
            try std.heap.page_allocator.alloc(wsa_mod.WSABUF, msg.msg_iovlen);
        defer if (msg.msg_iovlen > wsabuf_stack.len) std.heap.page_allocator.free(wsabufs);

        var i: usize = 0;
        while (i < msg.msg_iovlen) : (i += 1) {
            const iov = msg.msg_iov[i];
            const len_u32 = std.math.cast(u32, iov.iov_len) orelse return error.InvalidArgument;
            wsabufs[i] = .{
                .len = len_u32,
                .buf = @constCast(iov.iov_base),
            };
        }

        const to = msg.msg_name;
        const to_len: i32 = if (to != null) @intCast(msg.msg_namelen) else 0;
        var sent: u32 = 0;
        const rc = wsa_mod.WSASendTo(
            sockfd,
            wsabufs.ptr,
            iovlen_u32,
            &sent,
            flags,
            to,
            to_len,
            null,
            null,
        );
        if (rc == wsa_mod.SOCKET_ERROR) {
            return mapWindowsLastErrorToIoError();
        }
        return sent;
    } else {
        const rc: isize = std.posix.system.sendmsg(sockfd, msg, @intCast(flags));
        if (rc < 0) return mapPosixErrToIoError(std.posix.errno(rc));
        return @intCast(rc);
    }
}

/// 接收带消息头的数据（高级 I/O）
pub fn recvmsg(sockfd: socket_t, msg: *msghdr_t, flags: u32) !usize {
    if (builtin.os.tag == .windows) {
        // Windows 实现说明：
        // - 使用 WSARecvFrom 支持多 buffer（WSABUF[]）
        // - msg_control/msg_controllen 暂不支持（需要时可改为 WSARecvMsg 扩展）
        if (msg.msg_control != null and msg.msg_controllen != 0) {
            return error.NotSupported;
        }

        // 说明：msg_name 非空时，msg_namelen 必须是有效长度。
        if (msg.msg_name != null and msg.msg_namelen == 0) {
            return error.InvalidArgument;
        }

        const wsa_mod = wsa;

        const iovlen_u32 = std.math.cast(u32, msg.msg_iovlen) orelse return error.InvalidArgument;
        if (iovlen_u32 == 0) return 0;

        var wsabuf_stack: [64]wsa_mod.WSABUF = undefined;
        const wsabufs = if (msg.msg_iovlen <= wsabuf_stack.len)
            wsabuf_stack[0..msg.msg_iovlen]
        else
            try std.heap.page_allocator.alloc(wsa_mod.WSABUF, msg.msg_iovlen);
        defer if (msg.msg_iovlen > wsabuf_stack.len) std.heap.page_allocator.free(wsabufs);

        var i: usize = 0;
        while (i < msg.msg_iovlen) : (i += 1) {
            const iov = msg.msg_iov[i];
            const len_u32 = std.math.cast(u32, iov.iov_len) orelse return error.InvalidArgument;
            wsabufs[i] = .{
                .len = len_u32,
                .buf = iov.iov_base,
            };
        }

        var recvd: u32 = 0;
        var inout_flags: u32 = flags;

        var from_len_i32: socklen_t = @intCast(msg.msg_namelen);
        const from_ptr: ?*sockaddr = msg.msg_name;
        const from_len_ptr: ?*socklen_t = if (from_ptr != null) &from_len_i32 else null;

        const rc = wsa_mod.WSARecvFrom(
            sockfd,
            wsabufs.ptr,
            iovlen_u32,
            &recvd,
            &inout_flags,
            from_ptr,
            from_len_ptr,
            null,
            null,
        );
        if (rc == wsa_mod.SOCKET_ERROR) {
            return mapWindowsLastErrorToIoError();
        }

        msg.msg_flags = @bitCast(inout_flags);
        if (from_len_ptr != null) {
            msg.msg_namelen = @intCast(from_len_i32);
        }
        return recvd;
    } else {
        const rc: isize = std.posix.system.recvmsg(sockfd, msg, @intCast(flags));
        if (rc < 0) return mapPosixErrToIoError(std.posix.errno(rc));
        return @intCast(rc);
    }
}

pub fn sendmsgTo(sockfd: socket_t, buf: []const u8, flags: u32, dest_addr: *const sockaddr, addrlen: socklen_t) !usize {
    var iov = [_]iovec_const_t{makeConstIovec(buf)};
    var msg = makeSendMsg(dest_addr, addrlen, iov[0..], null, 0);
    return sendmsg(sockfd, &msg, flags);
}

pub fn sendmsgConnected(sockfd: socket_t, buf: []const u8, flags: u32) !usize {
    var iov = [_]iovec_const_t{makeConstIovec(buf)};
    var msg = makeSendMsg(null, 0, iov[0..], null, 0);
    return sendmsg(sockfd, &msg, flags);
}

pub const RecvMsgResult = struct {
    len: usize,
    truncated: bool,
};

pub fn recvmsgFrom(sockfd: socket_t, buf: []u8, flags: u32, src_addr: *sockaddr, addrlen: *socklen_t) !RecvMsgResult {
    var iov = [_]iovec_t{makeIovec(buf)};
    var msg = makeRecvMsg(src_addr, addrlen.*, iov[0..], null, 0);
    const nread = try recvmsg(sockfd, &msg, flags);
    if (@hasField(msghdr_t, "msg_namelen")) {
        addrlen.* = msg.msg_namelen;
    } else {
        addrlen.* = msg.namelen;
    }
    const msg_flags = if (@hasField(msghdr_t, "msg_flags")) msg.msg_flags else msg.flags;
    return .{
        .len = nread,
        .truncated = builtin.os.tag != .windows and
            (@as(u32, @bitCast(msg_flags)) & std.posix.MSG.TRUNC) != 0,
    };
}

pub const RecvMsgBatchItem = struct {
    buffer: []u8,
    addr: ?*sockaddr = null,
    addrlen: ?*socklen_t = null,
    len: usize = 0,
    truncated: bool = false,
};

pub const SendMsgBatchItem = struct {
    buffer: []const u8,
    addr: *const sockaddr,
    addrlen: socklen_t,
    len: usize = 0,
};

pub const SendMsgConnectedBatchItem = struct {
    buffer: []const u8,
    len: usize = 0,
};

pub const max_mmsg_batch: usize = 16;

pub fn recvmmsgBatch(sockfd: socket_t, items: []RecvMsgBatchItem, flags: u32) !usize {
    if (items.len == 0) return 0;
    if (builtin.os.tag != .linux or items.len == 1) {
        return recvmmsgFallback(sockfd, items[0..@min(items.len, max_mmsg_batch)], flags);
    }

    const linux = std.os.linux;
    const batch_len = @min(items.len, max_mmsg_batch);
    var iovs: [max_mmsg_batch]iovec_t = undefined;
    var msgs: [max_mmsg_batch]linux.mmsghdr = undefined;

    for (items[0..batch_len], 0..) |*item, i| {
        iovs[i] = makeIovec(item.buffer);
        msgs[i] = .{
            .hdr = .{
                .name = item.addr,
                .namelen = if (item.addrlen) |addrlen| addrlen.* else 0,
                .iov = @ptrCast(&iovs[i]),
                .iovlen = 1,
                .control = null,
                .controllen = 0,
                .flags = 0,
            },
            .len = 0,
        };
    }

    const rc = linux.recvmmsg(@intCast(sockfd), &msgs, @intCast(batch_len), flags, null);
    const e = linux.errno(rc);
    if (e != .SUCCESS) {
        if (e == .NOSYS) return recvmmsgFallback(sockfd, items[0..batch_len], flags);
        return mapPosixErrToIoError(e);
    }

    const count: usize = @intCast(rc);
    for (items[0..count], 0..) |*item, i| {
        item.len = msgs[i].len;
        item.truncated = (@as(u32, @bitCast(msgs[i].hdr.flags)) & std.posix.MSG.TRUNC) != 0;
        if (item.addrlen) |addrlen| addrlen.* = msgs[i].hdr.namelen;
    }
    return count;
}

pub fn sendmmsgToBatch(sockfd: socket_t, items: []SendMsgBatchItem, flags: u32) !usize {
    if (items.len == 0) return 0;
    if (builtin.os.tag != .linux or items.len == 1) {
        return sendmmsgFallback(sockfd, items[0..@min(items.len, max_mmsg_batch)], flags);
    }

    const linux = std.os.linux;
    const batch_len = @min(items.len, max_mmsg_batch);
    var iovs: [max_mmsg_batch]iovec_t = undefined;
    var msgs: [max_mmsg_batch]linux.mmsghdr = undefined;

    for (items[0..batch_len], 0..) |*item, i| {
        iovs[i] = makeIovec(@constCast(item.buffer));
        msgs[i] = .{
            .hdr = .{
                .name = @constCast(item.addr),
                .namelen = item.addrlen,
                .iov = @ptrCast(&iovs[i]),
                .iovlen = 1,
                .control = null,
                .controllen = 0,
                .flags = 0,
            },
            .len = 0,
        };
    }

    const rc = linux.sendmmsg(@intCast(sockfd), &msgs, @intCast(batch_len), flags);
    const e = linux.errno(rc);
    if (e != .SUCCESS) {
        if (e == .NOSYS) return sendmmsgFallback(sockfd, items[0..batch_len], flags);
        return mapPosixErrToIoError(e);
    }

    const count: usize = @intCast(rc);
    for (items[0..count], 0..) |*item, i| {
        item.len = msgs[i].len;
    }
    return count;
}

pub fn sendmmsgConnectedBatch(sockfd: socket_t, items: []SendMsgConnectedBatchItem, flags: u32) !usize {
    if (items.len == 0) return 0;
    if (builtin.os.tag != .linux or items.len == 1) {
        return sendmmsgConnectedFallback(sockfd, items[0..@min(items.len, max_mmsg_batch)], flags);
    }

    const linux = std.os.linux;
    const batch_len = @min(items.len, max_mmsg_batch);
    var iovs: [max_mmsg_batch]iovec_t = undefined;
    var msgs: [max_mmsg_batch]linux.mmsghdr = undefined;

    for (items[0..batch_len], 0..) |*item, i| {
        iovs[i] = makeIovec(@constCast(item.buffer));
        msgs[i] = .{
            .hdr = .{
                .name = null,
                .namelen = 0,
                .iov = @ptrCast(&iovs[i]),
                .iovlen = 1,
                .control = null,
                .controllen = 0,
                .flags = 0,
            },
            .len = 0,
        };
    }

    const rc = linux.sendmmsg(@intCast(sockfd), &msgs, @intCast(batch_len), flags);
    const e = linux.errno(rc);
    if (e != .SUCCESS) {
        if (e == .NOSYS) return sendmmsgConnectedFallback(sockfd, items[0..batch_len], flags);
        return mapPosixErrToIoError(e);
    }

    const count: usize = @intCast(rc);
    for (items[0..count], 0..) |*item, i| {
        item.len = msgs[i].len;
    }
    return count;
}

fn recvmmsgFallback(sockfd: socket_t, items: []RecvMsgBatchItem, flags: u32) !usize {
    var count: usize = 0;
    for (items) |*item| {
        item.len = 0;
        item.truncated = false;
        var discard_addr: socket_mod.sockaddr_storage = std.mem.zeroes(socket_mod.sockaddr_storage);
        var discard_addrlen: socklen_t = @sizeOf(socket_mod.sockaddr_storage);
        const addr = item.addr orelse @as(*sockaddr, @ptrCast(&discard_addr));
        const addrlen = item.addrlen orelse &discard_addrlen;
        const result = while (true) {
            break recvmsgFrom(sockfd, item.buffer, flags, addr, addrlen) catch |err| {
                if (err == error.Interrupted) continue;
                if (count != 0) return count;
                return err;
            };
        };
        item.len = result.len;
        item.truncated = result.truncated;
        count += 1;
    }
    return count;
}

fn sendmmsgFallback(sockfd: socket_t, items: []SendMsgBatchItem, flags: u32) !usize {
    var count: usize = 0;
    for (items) |*item| {
        item.len = 0;
        item.len = sendmsgTo(sockfd, item.buffer, flags, item.addr, item.addrlen) catch |err| {
            if (count != 0) return count;
            return err;
        };
        count += 1;
    }
    return count;
}

fn sendmmsgConnectedFallback(sockfd: socket_t, items: []SendMsgConnectedBatchItem, flags: u32) !usize {
    var count: usize = 0;
    for (items) |*item| {
        item.len = 0;
        item.len = sendmsgConnected(sockfd, item.buffer, flags) catch |err| {
            if (count != 0) return count;
            return err;
        };
        count += 1;
    }
    return count;
}

/// Builds a message borrowing address, vectors and control data through sendmsg.
pub fn makeSendMsg(dest_addr: ?*const sockaddr, addrlen: socklen_t, iov: []const iovec_const_t, control: ?*const anyopaque, control_len: usize) msghdr_const_t {
    if (@hasField(msghdr_const_t, "msg_name")) {
        return .{
            .msg_name = dest_addr,
            .msg_namelen = addrlen,
            .msg_iov = iov.ptr,
            .msg_iovlen = @intCast(iov.len),
            .msg_control = control,
            .msg_controllen = @intCast(control_len),
            .msg_flags = 0,
        };
    }
    return .{
        .name = dest_addr,
        .namelen = addrlen,
        .iov = iov.ptr,
        .iovlen = @intCast(iov.len),
        .control = control,
        .controllen = @intCast(control_len),
        .flags = 0,
    };
}

fn makeRecvMsg(src_addr: *sockaddr, addrlen: socklen_t, iov: []iovec_t, control: ?*anyopaque, control_len: usize) msghdr_t {
    if (@hasField(msghdr_t, "msg_name")) {
        return .{
            .msg_name = src_addr,
            .msg_namelen = addrlen,
            .msg_iov = iov.ptr,
            .msg_iovlen = @intCast(iov.len),
            .msg_control = control,
            .msg_controllen = @intCast(control_len),
            .msg_flags = 0,
        };
    }
    return .{
        .name = src_addr,
        .namelen = addrlen,
        .iov = iov.ptr,
        .iovlen = @intCast(iov.len),
        .control = control,
        .controllen = @intCast(control_len),
        .flags = 0,
    };
}

/// 将 timeout_ms 转为单调钟 deadline（纳秒）。
/// timeout_ms == 0 表示不设超时（无限等待），返回 null。
pub fn makeDeadlineNs(timeout_ms: u64) ?u64 {
    if (timeout_ms == 0) return null;
    const delta = std.math.mul(u64, timeout_ms, std.time.ns_per_ms) catch std.math.maxInt(u64);
    return std.math.add(u64, compat_time.monotonicNs(), delta) catch std.math.maxInt(u64);
}

/// 将 deadline 转换为 poll() 所需的毫秒超时。
/// - deadline == null → 返回 -1（无限等待）。
/// - deadline 已过   → 返回 error.Timeout。
pub fn remainingMs(deadline_ns: ?u64) !i32 {
    if (deadline_ns == null) return -1;
    const now = compat_time.monotonicNs();
    const deadline = deadline_ns.?;
    if (now >= deadline) return error.Timeout;
    return compat_time.pollTimeoutMs(deadline - now);
}

/// 等待单个 socket 可读/可写（events 为 POLL.IN / POLL.OUT 的组合）。
pub fn waitSocket(sock: socket_mod.socket_t, events: u32, timeout_ms: i32) !void {
    // 停机阶段要优先响应 stop wakeup，避免握手/读写/close_notify 继续把各自超时跑满。
    if (compat_signal.shouldStop()) return error.Interrupted;

    var socket_only = [_]compat_poll.pollfd{.{
        .fd = sock,
        .events = @intCast(events),
        .revents = 0,
    }};
    const stop_fd = compat_signal.stopWakeupFd();
    var with_stop = [_]compat_poll.pollfd{
        .{
            .fd = sock,
            .events = @intCast(events),
            .revents = 0,
        },
        .{
            .fd = stop_fd orelse compat_poll.INVALID_FD,
            .events = @intCast(compat_poll.POLL.IN),
            .revents = 0,
        },
    };

    const use_stop_fd = stop_fd != null and stop_fd.? != sock;
    const n_ready = if (use_stop_fd)
        try compat_poll.poll(&with_stop, timeout_ms)
    else
        try compat_poll.poll(&socket_only, timeout_ms);
    if (n_ready == 0) return error.Timeout;

    if (use_stop_fd and (with_stop[1].revents & @as(i16, @intCast(compat_poll.POLL.IN | compat_poll.POLL.HUP | compat_poll.POLL.ERR | compat_poll.POLL.NVAL))) != 0) {
        return error.Interrupted;
    }

    const re: u32 = @as(u16, @bitCast(if (use_stop_fd) with_stop[0].revents else socket_only[0].revents));
    if ((re & @as(u32, @intCast(compat_poll.POLL.NVAL))) != 0) return error.BadFileDescriptor;

    const ready_mask: u32 = events & (@as(u32, @intCast(compat_poll.POLL.IN)) |
        @as(u32, @intCast(compat_poll.POLL.OUT)));
    if ((re & ready_mask) != 0) return;

    // EOF is readable: let recv drain buffered bytes and report zero itself.
    if ((re & @as(u32, @intCast(compat_poll.POLL.HUP))) != 0) {
        if ((events & @as(u32, @intCast(compat_poll.POLL.IN))) != 0) return;
        return error.EndOfStream;
    }
    if ((re & @as(u32, @intCast(compat_poll.POLL.ERR))) != 0) return error.IoFailed;
    if (compat_signal.shouldStop()) return error.Interrupted;
    return error.IoFailed;
}

/// 等待 socket 可读。
pub fn waitReadable(sock: socket_mod.socket_t, timeout_ms: i32) !void {
    return waitSocket(sock, @as(u32, @intCast(compat_poll.POLL.IN)), timeout_ms);
}

/// 等待 socket 可写。
pub fn waitWritable(sock: socket_mod.socket_t, timeout_ms: i32) !void {
    return waitSocket(sock, @as(u32, @intCast(compat_poll.POLL.OUT)), timeout_ms);
}

/// 在 deadline 约束下等待 socket 就绪。
pub fn waitSocketUntil(sock: socket_mod.socket_t, events: u32, deadline_ns: ?u64) !void {
    return waitSocket(sock, events, try remainingMs(deadline_ns));
}

/// 非阻塞 connect 完成后通过 SO_ERROR 校验连接结果。
pub fn checkConnectResult(sockfd: socket_mod.socket_t) !void {
    var so_err: i32 = 0;
    var optlen: socket_mod.socklen_t = @intCast(@sizeOf(i32));
    try socket_mod.getsockopt(sockfd, socket_mod.SOL.SOCKET, socket_mod.SO.ERROR, std.mem.asBytes(&so_err), &optlen);
    try checkConnectErrorCode(so_err);
}

/// SO_ERROR alone does not prove completion: a nonblocking connect may still be
/// in progress (SO_ERROR == 0) while the owner loop reports synthetic work
/// readiness. getpeername only succeeds after the peer address is installed.
pub fn connectCompleted(sockfd: socket_mod.socket_t) !bool {
    // Synthetic owner-loop work can report the registered interest before the
    // kernel connect completes; probe real writability first.
    var probe = [_]compat_poll.pollfd{.{
        .fd = sockfd,
        .events = @intCast(compat_poll.POLL.OUT),
        .revents = 0,
    }};
    if (try compat_poll.poll(&probe, 0) == 0) return false;

    var so_err: i32 = 0;
    var optlen: socket_mod.socklen_t = @intCast(@sizeOf(i32));
    try socket_mod.getsockopt(sockfd, socket_mod.SOL.SOCKET, socket_mod.SO.ERROR, std.mem.asBytes(&so_err), &optlen);
    try checkConnectErrorCode(so_err);

    var peer: socket_mod.sockaddr_storage = std.mem.zeroes(socket_mod.sockaddr_storage);
    var peer_len: socket_mod.socklen_t = @intCast(@sizeOf(socket_mod.sockaddr_storage));
    socket_mod.getpeername(sockfd, @ptrCast(&peer), &peer_len) catch return false;
    return true;
}

/// 等待非阻塞 connect 完成，并检查结果。
pub fn waitConnect(sockfd: socket_mod.socket_t, deadline_ns: ?u64) !void {
    waitWritable(sockfd, try remainingMs(deadline_ns)) catch |err| {
        // A failed connect may signal only HUP/ERR; SO_ERROR carries its cause.
        if (err == error.EndOfStream or err == error.IoFailed) try checkConnectResult(sockfd);
        return err;
    };
    try checkConnectResult(sockfd);
}

/// 在 deadline 约束下将整个字节切片发送到非阻塞流 socket。
pub fn sendAll(fd: socket_mod.socket_t, data: []const u8, deadline_ns: ?u64) !void {
    var off: usize = 0;
    while (off < data.len) {
        const n = send(fd, data[off..], 0) catch |err| switch (err) {
            error.Interrupted => continue,
            error.WouldBlock => {
                try waitWritable(fd, try remainingMs(deadline_ns));
                continue;
            },
            else => return err,
        };
        if (n == 0) return error.ConnectionClosed;
        off += n;
    }
}

/// 在 deadline 约束下从非阻塞流 socket 精确读满 buf。
pub fn recvExact(fd: socket_mod.socket_t, buf: []u8, deadline_ns: ?u64) !void {
    var off: usize = 0;
    while (off < buf.len) {
        const n = recv(fd, buf[off..], 0) catch |err| switch (err) {
            error.Interrupted => continue,
            error.WouldBlock => {
                try waitReadable(fd, try remainingMs(deadline_ns));
                continue;
            },
            else => return err,
        };
        if (n == 0) return error.EndOfStream;
        off += n;
    }
}
