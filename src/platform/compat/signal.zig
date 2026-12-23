// POSIX shutdown signals and failure reporting.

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

var state_mutex: std.Io.Mutex = .init;
var init_ref_count: usize = 0;
var old_sigint: std.posix.Sigaction = undefined;
var old_sigterm: std.posix.Sigaction = undefined;
var old_sigalrm: std.posix.Sigaction = undefined;

// Bound shutdown even when startup blocks before the main loop.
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

/// The first signal requests shutdown. A second forces immediate exit.
/// Use _exit because libc exit handlers are unsafe in signal context.
fn posixSignalHandler(_: std.posix.SIG) callconv(.c) void {
    const errno = std.c._errno();
    const saved_errno = errno.*;
    defer errno.* = saved_errno;
    if (!enterCallback()) return;
    if (stop_requested.swap(true, .acq_rel)) {
        std.c._exit(1);
    }
    triggerStopWakeupSignalSafe();
    shutdown_alarm_armed.store(true, .release);
    _ = std.c.alarm(FORCE_EXIT_GRACE_SECONDS);
    leaveCallback();
    // Only async-signal-safe output is allowed here.
    const msg = "\n[signal] 收到退出信号，正在优雅关闭（再次按 Ctrl+C 或等待数秒将强制退出）\n";
    _ = std.c.write(2, msg.ptr, msg.len);
}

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
    std.posix.sigaction(.ALRM, &alarm_act, &old_sigalrm);

    // Admit callbacks before installing SIGINT/SIGTERM so early signals are never dropped.
    callback_state.store(1, .release);

    const act = std.posix.Sigaction{
        .handler = .{ .handler = posixSignalHandler },
        .mask = std.posix.sigemptyset(),
        .flags = 0,
    };

    std.posix.sigaction(.INT, &act, &old_sigint);
    std.posix.sigaction(.TERM, &act, &old_sigterm);

    init_ref_count = 1;
}

pub fn deinit() void {
    state_mutex.lockUncancelable(std.Options.debug_io);
    defer state_mutex.unlock(std.Options.debug_io);

    if (init_ref_count == 0) return;
    init_ref_count -= 1;
    if (init_ref_count != 0) return;

    _ = callback_state.fetchAnd(~@as(u32, 1), .acq_rel);
    // Only nonblocking pipe writes and alarm setup remain in admitted callbacks.
    while (callback_state.load(.acquire) != 0) std.atomic.spinLoopHint();

    std.posix.sigaction(.INT, &old_sigint, null);
    std.posix.sigaction(.TERM, &old_sigterm, null);
    if (shutdown_alarm_armed.swap(false, .acq_rel)) {
        _ = std.c.alarm(0);
    }
    std.posix.sigaction(.ALRM, &old_sigalrm, null);

    if (posix_stop_wakeup) |stop_wakeup| {
        socket.close(stop_wakeup.recv_fd);
        socket.close(stop_wakeup.send_fd);
    }
    posix_stop_wakeup = null;
    stop_requested.store(false, .release);
    failure_requested.store(false, .release);
}

pub fn shouldStop() bool {
    return stop_requested.load(.acquire);
}

pub fn requestStop() void {
    stop_requested.store(true, .release);
    state_mutex.lockUncancelable(std.Options.debug_io);
    defer state_mutex.unlock(std.Options.debug_io);
    triggerStopWakeupSignalSafe();
}

pub fn requestFailure() void {
    failure_requested.store(true, .release);
    requestStop();
}

/// Check after joining workers and before signal teardown.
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
