// src/platform/compat/signal_windows.zig - Windows 控制事件与停止唤醒封装

const std = @import("std");
const socket = @import("socket.zig");
const wakeup = @import("wakeup.zig");
const console = @import("console.zig");

const windows = std.os.windows;

var stop_requested = std.atomic.Value(bool).init(false);
var failure_requested = std.atomic.Value(bool).init(false);
var windows_stop_wakeup: ?wakeup.WakeupSocket = null;
var installed = false;
var shutdown_complete: ?windows.HANDLE = null;
var state_mutex: std.Io.Mutex = .init;
var init_ref_count: usize = 0;

const FORCE_EXIT_GRACE_SECONDS: u32 = 5;
const SIGABRT: c_int = 22;

extern "c" fn signal(sig: c_int, func: ?*const fn (c_int) callconv(.c) void) ?*const anyopaque;

fn windowsAbortHandler(_: c_int) callconv(.c) void {
    console.writeAll("\n[signal] SIGABRT received, dumping stack trace:\n");
    std.debug.dumpCurrentStackTrace(.{});
}

extern "kernel32" fn SetConsoleCtrlHandler(
    handler_routine: ?*const fn (windows.DWORD) callconv(.winapi) windows.BOOL,
    add: windows.BOOL,
) callconv(.winapi) windows.BOOL;
extern "kernel32" fn CreateEventW(?*anyopaque, windows.BOOL, windows.BOOL, ?[*:0]const u16) callconv(.winapi) ?windows.HANDLE;
extern "kernel32" fn SetEvent(windows.HANDLE) callconv(.winapi) windows.BOOL;
extern "kernel32" fn WaitForSingleObject(windows.HANDLE, windows.DWORD) callconv(.winapi) windows.DWORD;
extern "kernel32" fn DuplicateHandle(windows.HANDLE, windows.HANDLE, windows.HANDLE, *windows.HANDLE, windows.DWORD, windows.BOOL, windows.DWORD) callconv(.winapi) windows.BOOL;
extern "kernel32" fn ExitProcess(uExitCode: windows.UINT) callconv(.winapi) noreturn;

fn triggerStopWakeup() void {
    if (windows_stop_wakeup) |*stop_wakeup| {
        stop_wakeup.trigger();
    }
}

fn windowsConsoleCtrlHandler(ctrl_type: windows.DWORD) callconv(.winapi) windows.BOOL {
    switch (ctrl_type) {
        0,
        1,
        2,
        5,
        6,
        => {
            state_mutex.lockUncancelable(std.Options.debug_io);
            if (!installed) {
                state_mutex.unlock(std.Options.debug_io);
                return windows.BOOL.TRUE;
            }
            if (stop_requested.swap(true, .acq_rel)) {
                state_mutex.unlock(std.Options.debug_io);
                ExitProcess(1);
            }
            // Each callback owns a handle to this installation's completion event.
            var completion: windows.HANDLE = undefined;
            const process = windows.GetCurrentProcess();
            if (DuplicateHandle(process, shutdown_complete.?, process, &completion, 0, .FALSE, windows.DUPLICATE_SAME_ACCESS) == .FALSE) {
                state_mutex.unlock(std.Options.debug_io);
                ExitProcess(1);
            }
            triggerStopWakeup();
            state_mutex.unlock(std.Options.debug_io);
            defer windows.CloseHandle(completion);

            var msg_buf: [192]u8 = undefined;
            const event_name = switch (ctrl_type) {
                0 => "CTRL_C_EVENT",
                1 => "CTRL_BREAK_EVENT",
                2 => "CTRL_CLOSE_EVENT",
                5 => "CTRL_LOGOFF_EVENT",
                6 => "CTRL_SHUTDOWN_EVENT",
                else => "UNKNOWN",
            };
            const msg = std.mem.print(
                &msg_buf,
                "\n[signal] 收到退出信号: type={s}({d})，正在优雅关闭（再次按 Ctrl+C 或等待数秒将强制退出）\n",
                .{ event_name, ctrl_type },
            ) catch "\n[signal] 收到退出信号，正在优雅关闭（再次按 Ctrl+C 或等待数秒将强制退出）\n";
            console.writeAll(msg);
            const wait_result = WaitForSingleObject(completion, FORCE_EXIT_GRACE_SECONDS * 1000);
            if (wait_result == 0) return windows.BOOL.TRUE;
            // Serialize the timeout decision with teardown; never terminate a later installation.
            state_mutex.lockUncancelable(std.Options.debug_io);
            if (WaitForSingleObject(completion, 0) == 0) {
                state_mutex.unlock(std.Options.debug_io);
                return windows.BOOL.TRUE;
            }
            ExitProcess(1);
        },
        else => return windows.BOOL.FALSE,
    }
}

pub fn init() !void {
    state_mutex.lockUncancelable(std.Options.debug_io);
    defer state_mutex.unlock(std.Options.debug_io);

    if (installed) {
        init_ref_count += 1;
        return;
    }
    stop_requested.store(false, .release);
    failure_requested.store(false, .release);

    windows_stop_wakeup = try wakeup.WakeupSocket.init();
    errdefer {
        windows_stop_wakeup.?.deinit();
        windows_stop_wakeup = null;
    }
    shutdown_complete = CreateEventW(null, .TRUE, .FALSE, null) orelse return error.SignalWakeupInitFailed;
    errdefer {
        windows.CloseHandle(shutdown_complete.?);
        shutdown_complete = null;
    }
    if (SetConsoleCtrlHandler(windowsConsoleCtrlHandler, windows.BOOL.TRUE) == .FALSE) {
        return error.SignalHandlerInstallFailed;
    }
    _ = signal(SIGABRT, windowsAbortHandler);
    installed = true;
    init_ref_count = 1;
}

pub fn deinit() void {
    state_mutex.lockUncancelable(std.Options.debug_io);
    defer state_mutex.unlock(std.Options.debug_io);

    if (init_ref_count > 1) {
        init_ref_count -= 1;
        return;
    }
    init_ref_count = 0;
    if (!installed) return;
    // A pending callback retains its own handle and is released without a fixed delay.
    if (SetEvent(shutdown_complete.?) == .FALSE) ExitProcess(1);
    windows.CloseHandle(shutdown_complete.?);
    shutdown_complete = null;
    _ = signal(SIGABRT, null);
    _ = SetConsoleCtrlHandler(windowsConsoleCtrlHandler, windows.BOOL.FALSE);
    if (windows_stop_wakeup) |*stop_wakeup| {
        stop_wakeup.deinit();
    }
    windows_stop_wakeup = null;
    installed = false;
    stop_requested.store(false, .release);
    failure_requested.store(false, .release);
}

pub fn shouldStop() bool {
    return stop_requested.load(.acquire);
}

pub fn requestStop() void {
    state_mutex.lockUncancelable(std.Options.debug_io);
    defer state_mutex.unlock(std.Options.debug_io);
    stop_requested.store(true, .release);
    triggerStopWakeup();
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
    if (windows_stop_wakeup) |*stop_wakeup| return stop_wakeup.recv_sock;
    return null;
}

pub fn drainStopWakeup() void {
    if (windows_stop_wakeup) |*stop_wakeup| {
        stop_wakeup.drain() catch @import("process.zig").terminateFailure();
    }
}
