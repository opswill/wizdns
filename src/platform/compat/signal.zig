// src/platform/compat/signal.zig - POSIX 进程信号与停止唤醒封装

const std = @import("std");
const builtin = @import("builtin");
const socket = @import("socket.zig");

var stop_requested = std.atomic.Value(bool).init(false);
var failure_requested = std.atomic.Value(bool).init(false);
var shutdown_alarm_armed = std.atomic.Value(bool).init(false);
// Low bit admits callbacks; remaining bits count owners of pipe/alarm state.
var callback_state = std.atomic.Value(u32).init(0);

fn enterCallback() bool {
    var state = callback_state.load(.acquire);
    while (state & 1 != 0) {
        state = callback_state.cmpxchgWeak(state, state + 2, .acquire, .monotonic) orelse return true;
    }
    return false;
}

fn leaveCallback() void {
    _ = callback_state.fetchSub(2, .release);
}

const PosixStopWakeup = struct {
    recv_fd: socket.socket_t,
    send_fd: socket.socket_t,
};

var posix_stop_wakeup: ?PosixStopWakeup = null;

var installed = false;
var state_mutex: std.Io.Mutex = .init;
var init_ref_count: usize = 0;
var old_sigint: ?std.posix.Sigaction = null;
var old_sigterm: ?std.posix.Sigaction = null;
var old_sigalrm: ?std.posix.Sigaction = null;

// 首次收到退出信号后，给优雅退出一个有限窗口；
// 若进程卡在不可中断阻塞（例如启动阶段某些库调用）超过该窗口，
// 则由 SIGALRM 触发 _exit(1) 强制退出，避免 systemd 固定等待 90s。
const FORCE_EXIT_GRACE_SECONDS: u32 = 5;

fn posixAlarmHandler(_: std.posix.SIG) callconv(.c) void {
    if (!enterCallback()) return;
    std.c._exit(1);
}

fn triggerStopWakeupSignalSafe() void {
    const stop_wakeup = posix_stop_wakeup orelse return;
    const b: [1]u8 = .{1};
    while (true) {
        const written = std.c.write(stop_wakeup.send_fd, &b, b.len);
        if (written == b.len) return;
        if (written < 0) switch (std.posix.errno(written)) {
            .INTR => continue,
            .AGAIN => return, // A full pipe already carries a readable stop notification.
            else => {},
        };
        // This also runs inside a signal handler; do not allocate, log, or unwind.
        std.c._exit(1);
    }
}

/// 第一次收到信号时设置 stop_requested，触发优雅关闭；
/// 第二次收到信号时直接强制退出（exit code 1），避免关闭流程卡住时用户无法脱困。
/// 这是 Docker/systemd/nginx/CoreDNS 等广泛采用的惯例。
///
/// 重要：第二次信号必须使用 std.c._exit（即 POSIX _exit），而非 std.process.exit。
/// 后者在 link_libc 模式下调用 libc exit()，会执行 atexit 清理、刷新 stdio 缓冲区等，
/// 不是 async-signal-safe 的，在信号处理器中调用会导致死锁（主线程持有 libc 内部锁时）。
fn posixSignalHandler(_: std.posix.SIG) callconv(.c) void {
    const errno = std.c._errno();
    const saved_errno = errno.*;
    defer errno.* = saved_errno;
    if (!enterCallback()) return;
    if (stop_requested.swap(true, .acq_rel)) {
        // 第二次信号：使用 _exit(1) 强制退出（async-signal-safe，不执行清理，不会死锁）
        std.c._exit(1);
    }
    triggerStopWakeupSignalSafe();
    // 首次信号后启动 alarm 兜底，确保最迟在 N 秒后强制退出。
    shutdown_alarm_armed.store(true, .release);
    _ = std.c.alarm(FORCE_EXIT_GRACE_SECONDS);
    leaveCallback();
    // 使用 write(2, ...) 向 stderr 输出提示——write 是 async-signal-safe 的。
    // 不能使用 std.debug.print / logger 等非信号安全的函数。
    const msg = "\n[signal] 收到退出信号，正在优雅关闭（再次按 Ctrl+C 或等待数秒将强制退出）\n";
    _ = std.c.write(2, msg.ptr, msg.len);
}

/// 初始化优雅退出信号处理。
///
/// - 上层模块不直接触碰平台信号 API，统一通过 compat 封装。
/// - 当前在 POSIX 安装 SIGINT/SIGTERM/SIGALRM 处理。
pub fn init() !void {
    state_mutex.lockUncancelable(std.Options.debug_io);
    defer state_mutex.unlock(std.Options.debug_io);

    if (init_ref_count > 0) {
        init_ref_count += 1;
        return;
    }

    stop_requested.store(false, .release);
    failure_requested.store(false, .release);

    var pipe_fds: [2]c_int = undefined;
    const rc = if (builtin.os.tag == .linux)
        std.c.pipe2(&pipe_fds, .{ .NONBLOCK = true, .CLOEXEC = true })
    else
        std.c.pipe(&pipe_fds);
    if (rc != 0) return error.SignalWakeupInitFailed;
    errdefer {
        socket.close(pipe_fds[0]);
        socket.close(pipe_fds[1]);
    }
    if (builtin.os.tag != .linux) {
        for (pipe_fds) |fd| {
            try socket.setNonBlocking(fd, true);
            try socket.setCloseOnExec(fd, true);
        }
    }
    posix_stop_wakeup = .{
        .recv_fd = pipe_fds[0],
        .send_fd = pipe_fds[1],
    };

    const alarm_act = std.posix.Sigaction{
        .handler = .{ .handler = posixAlarmHandler },
        .mask = std.posix.sigemptyset(),
        .flags = 0,
    };
    var prev_alarm: std.posix.Sigaction = undefined;
    std.posix.sigaction(.ALRM, &alarm_act, &prev_alarm);
    old_sigalrm = prev_alarm;

    // Admit callbacks before installing SIGINT/SIGTERM so early signals are never dropped.
    callback_state.store(1, .release);

    const act = std.posix.Sigaction{
        .handler = .{ .handler = posixSignalHandler },
        .mask = std.posix.sigemptyset(),
        .flags = 0,
    };

    var prev_int: std.posix.Sigaction = undefined;
    std.posix.sigaction(.INT, &act, &prev_int);
    old_sigint = prev_int;

    var prev_term: std.posix.Sigaction = undefined;
    std.posix.sigaction(.TERM, &act, &prev_term);
    old_sigterm = prev_term;

    installed = true;
    init_ref_count = 1;
}

/// 反初始化并恢复原始信号处理器。
pub fn deinit() void {
    state_mutex.lockUncancelable(std.Options.debug_io);
    defer state_mutex.unlock(std.Options.debug_io);

    if (init_ref_count > 1) {
        init_ref_count -= 1;
        return;
    }
    init_ref_count = 0;

    if (!installed) return;

    _ = callback_state.fetchAnd(~@as(u32, 1), .acq_rel);
    // Only nonblocking pipe writes and alarm setup remain in admitted callbacks.
    while (callback_state.load(.acquire) != 0) std.atomic.spinLoopHint();

    if (old_sigint) |old| {
        std.posix.sigaction(.INT, &old, null);
    }
    if (old_sigterm) |old| {
        std.posix.sigaction(.TERM, &old, null);
    }
    if (shutdown_alarm_armed.swap(false, .acq_rel)) {
        _ = std.c.alarm(0);
    }
    if (old_sigalrm) |old| {
        std.posix.sigaction(.ALRM, &old, null);
    }

    installed = false;
    old_sigint = null;
    old_sigterm = null;
    old_sigalrm = null;
    if (posix_stop_wakeup) |stop_wakeup| {
        socket.close(stop_wakeup.recv_fd);
        socket.close(stop_wakeup.send_fd);
    }
    posix_stop_wakeup = null;
    stop_requested.store(false, .release);
    failure_requested.store(false, .release);
}

/// 查询是否收到退出信号。
pub fn shouldStop() bool {
    return stop_requested.load(.acquire);
}

/// 主动请求优雅停止。
///
/// 启动阶段若部分子线程已就绪、随后又发生致命错误，
/// 应由应用层显式触发统一停机，避免后台线程继续运行并访问已回收状态。
pub fn requestStop() void {
    stop_requested.store(true, .release);
    state_mutex.lockUncancelable(std.Options.debug_io);
    defer state_mutex.unlock(std.Options.debug_io);
    triggerStopWakeupSignalSafe();
}

/// 记录不可恢复的运行故障并请求停机；普通停止请求不能清除故障。
/// 调用者必须在 signal 的初始化生命周期内，最终 deinit 前 join 所有使用者。
pub fn requestFailure() void {
    failure_requested.store(true, .release);
    requestStop();
}

/// 应用在运行线程全部退出后、最终 deinit 前读取退出状态。
pub fn hasFailure() bool {
    return failure_requested.load(.acquire);
}

pub fn stopWakeupFd() ?socket.socket_t {
    if (posix_stop_wakeup) |stop_wakeup| return stop_wakeup.recv_fd;
    return null;
}

pub fn drainStopWakeup() void {
    const stop_wakeup = posix_stop_wakeup orelse return;
    var buf: [128]u8 = undefined;
    while (true) {
        const rc = std.c.read(stop_wakeup.recv_fd, &buf, buf.len);
        if (rc > 0) continue;
        if (rc == 0) return;
        switch (std.posix.errno(rc)) {
            .AGAIN => return,
            .INTR => continue,
            else => return,
        }
    }
}
