// Spawns interruptible console children and delivers platform-native shutdown requests.
const std = @import("std");
const builtin = @import("builtin");
const windows = std.os.windows;
const kernel = struct {
    extern "kernel32" fn GetConsoleCP() callconv(.winapi) u32;
    extern "kernel32" fn AllocConsole() callconv(.winapi) windows.BOOL;
    extern "kernel32" fn GetStdHandle(u32) callconv(.winapi) ?windows.HANDLE;
    extern "kernel32" fn SetStdHandle(u32, ?windows.HANDLE) callconv(.winapi) windows.BOOL;
    extern "kernel32" fn GetProcessId(windows.HANDLE) callconv(.winapi) u32;
    extern "kernel32" fn GenerateConsoleCtrlEvent(u32, u32) callconv(.winapi) windows.BOOL;
    extern "kernel32" fn DuplicateHandle(windows.HANDLE, windows.HANDLE, windows.HANDLE, *windows.HANDLE, u32, windows.BOOL, u32) callconv(.winapi) windows.BOOL;
    extern "kernel32" fn TerminateProcess(windows.HANDLE, u32) callconv(.winapi) windows.BOOL;
    extern "kernel32" fn GetExitCodeProcess(windows.HANDLE, *u32) callconv(.winapi) windows.BOOL;
};
var spawn_mutex: std.Io.Mutex = .init;

/// The caller owns the returned child and must wait or kill it. Stdin/stdout are
/// ignored; stderr may be borrowed for the duration of this call. argv[0] is absolute.
pub fn spawn(io: std.Io, allocator: std.mem.Allocator, argv: []const []const u8, cwd: std.Io.Dir, stderr: ?std.Io.File) !std.process.Child {
    if (builtin.os.tag != .windows) return std.process.spawn(io, .{
        .argv = argv,
        .cwd = .{ .dir = cwd },
        .stdin = .ignore,
        .stdout = .ignore,
        .stderr = if (stderr) |file| .{ .file = file } else .ignore,
    });
    if (argv.len == 0 or !std.Io.Dir.path.isAbsolute(argv[0])) return error.InvalidExecutablePath;
    spawn_mutex.lockUncancelable(io);
    defer spawn_mutex.unlock(io);
    if (kernel.GetConsoleCP() == 0) {
        const ids = [_]u32{ @bitCast(@as(i32, -10)), @bitCast(@as(i32, -11)), @bitCast(@as(i32, -12)) };
        var handles: [3]?windows.HANDLE = undefined;
        for (ids, 0..) |id, i| handles[i] = kernel.GetStdHandle(id);
        if (kernel.AllocConsole() == .FALSE) return error.ConsoleCreationFailed;
        // AllocConsole replaces std handles; preserve the caller's pipe protocol.
        for (ids, handles) |id, handle| if (kernel.SetStdHandle(id, handle) == .FALSE) return error.ConsoleHandleRestoreFailed;
    }
    var arena = std.heap.ArenaAllocator.init(allocator);
    defer arena.deinit();
    const a = arena.allocator();
    var command: std.Io.Writer.Allocating = .init(a);
    for (argv, 0..) |arg, i| {
        if (i != 0) try command.writer.writeByte(' ');
        try quoteWindowsArgument(&command.writer, arg);
    }
    const command_w = try std.unicode.wtf8ToWtf16LeAllocZ(a, command.written());
    const binary_w = try std.unicode.wtf8ToWtf16LeAllocZ(a, argv[0]);
    const cwd_w = try std.unicode.wtf8ToWtf16LeAllocZ(a, try cwd.realPathFileAlloc(io, ".", a));
    // Zig's NT file API treats an unqualified NUL as a relative filename.
    var nul = try std.Io.Dir.cwd().openFile(io, "\\\\.\\NUL", .{ .mode = .read_write });
    defer nul.close(io);
    const input = try duplicate(nul.handle, true);
    defer windows.CloseHandle(input);
    const output = try duplicate(nul.handle, true);
    defer windows.CloseHandle(output);
    const err = try duplicate(if (stderr) |file| file.handle else nul.handle, true);
    defer windows.CloseHandle(err);
    var startup = std.mem.zeroes(windows.STARTUPINFOW);
    startup.cb = @sizeOf(windows.STARTUPINFOW);
    startup.dwFlags = windows.STARTF_USESTDHANDLES;
    startup.hStdInput = input;
    startup.hStdOutput = output;
    startup.hStdError = err;
    var result: windows.PROCESS.INFORMATION = undefined;
    if (windows.kernel32.CreateProcessW(binary_w, command_w, null, null, .TRUE, .{ .create_new_process_group = true }, null, cwd_w, &startup, &result) == .FALSE) return error.ProcessSpawnFailed;
    return .{ .id = result.hProcess, .thread_handle = result.hThread, .stdin = null, .stdout = null, .stderr = null, .request_resource_usage_statistics = false };
}

/// Encodes one argument using Windows CommandLineToArgvW/CRT quoting rules.
pub fn quoteWindowsArgument(writer: *std.Io.Writer, argument: []const u8) !void {
    try writer.writeByte('"');
    var backslashes: usize = 0;
    for (argument) |c| {
        if (c == '\\') {
            backslashes += 1;
            continue;
        }
        try writer.splatByteAll('\\', backslashes * (if (c == '"') @as(usize, 2) else 1));
        backslashes = 0;
        if (c == '"') try writer.writeByte('\\');
        try writer.writeByte(c);
    }
    try writer.splatByteAll('\\', backslashes * 2);
    try writer.writeByte('"');
}

/// Retains a Windows process handle for a concurrent observer. On POSIX the pid is borrowed.
pub fn retain(id: std.process.Child.Id) !std.process.Child.Id {
    if (builtin.os.tag == .windows) return duplicate(id, false);
    return id;
}
pub fn release(id: std.process.Child.Id) void {
    if (builtin.os.tag == .windows) windows.CloseHandle(id);
}
pub fn exitCode(id: std.process.Child.Id) ?u32 {
    if (builtin.os.tag != .windows) return null;
    var code: u32 = 0;
    if (kernel.GetExitCodeProcess(id, &code) == .FALSE) return null;
    return code;
}
pub fn requestStop(id: std.process.Child.Id) !void {
    if (builtin.os.tag == .windows) {
        const pid = kernel.GetProcessId(id);
        if (pid == 0 or kernel.GenerateConsoleCtrlEvent(1, pid) == .FALSE) return error.ProcessSignalFailed;
    } else try std.posix.kill(id, .TERM);
}
pub fn forceStop(id: std.process.Child.Id) void {
    if (builtin.os.tag == .windows) {
        _ = kernel.TerminateProcess(id, 1);
    } else {
        std.posix.kill(id, .KILL) catch {};
    }
}
fn duplicate(handle: windows.HANDLE, inherit: bool) !windows.HANDLE {
    var result: windows.HANDLE = undefined;
    const current = windows.GetCurrentProcess();
    if (kernel.DuplicateHandle(current, handle, current, &result, 0, if (inherit) .TRUE else .FALSE, windows.DUPLICATE_SAME_ACCESS) == .FALSE) return error.HandleDuplicationFailed;
    return result;
}
