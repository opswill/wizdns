// Process resource usage and limits.

const builtin = @import("builtin");
const std = @import("std");
const compat_atomic = @import("atomic.zig");

/// Irrecoverable runtime failure: terminate every thread with status 1 without
/// running cleanup or exit callbacks that could touch unretired resources.
pub fn terminateFailure() noreturn {
    if (builtin.os.tag == .windows) {
        const kernel = struct {
            extern "kernel32" fn TerminateProcess(std.os.windows.HANDLE, std.os.windows.UINT) callconv(.winapi) std.os.windows.BOOL;
        };
        _ = kernel.TerminateProcess(std.os.windows.GetCurrentProcess(), 1);
        @trap();
    }
    std.c._exit(1);
}

const windows_process = if (builtin.os.tag == .windows)
    struct {
        const windows = std.os.windows;

        pub const FILETIME = extern struct {
            dwLowDateTime: u32,
            dwHighDateTime: u32,
        };

        pub const PROCESS_MEMORY_COUNTERS_EX = extern struct {
            cb: windows.DWORD,
            PageFaultCount: windows.DWORD,
            PeakWorkingSetSize: usize,
            WorkingSetSize: usize,
            QuotaPeakPagedPoolUsage: usize,
            QuotaPagedPoolUsage: usize,
            QuotaPeakNonPagedPoolUsage: usize,
            QuotaNonPagedPoolUsage: usize,
            PagefileUsage: usize,
            PeakPagefileUsage: usize,
            PrivateUsage: usize,
        };

        pub const PROCESSENTRY32W = extern struct {
            dwSize: windows.DWORD,
            cntUsage: windows.DWORD,
            th32ProcessID: windows.DWORD,
            th32DefaultHeapID: usize,
            th32ModuleID: windows.DWORD,
            cntThreads: windows.DWORD,
            th32ParentProcessID: windows.DWORD,
            pcPriClassBase: windows.LONG,
            dwFlags: windows.DWORD,
            szExeFile: [260]u16,
        };

        pub const TH32CS_SNAPPROCESS: windows.DWORD = 0x2;
        extern "kernel32" fn CreateToolhelp32Snapshot(flags: windows.DWORD, process_id: windows.DWORD) callconv(.winapi) windows.HANDLE;
        extern "kernel32" fn Process32FirstW(snapshot: windows.HANDLE, entry: *PROCESSENTRY32W) callconv(.winapi) windows.BOOL;
        extern "kernel32" fn Process32NextW(snapshot: windows.HANDLE, entry: *PROCESSENTRY32W) callconv(.winapi) windows.BOOL;

        extern "kernel32" fn GetCurrentProcess() callconv(.winapi) windows.HANDLE;
        extern "kernel32" fn GetProcessTimes(
            hProcess: windows.HANDLE,
            lpCreationTime: *FILETIME,
            lpExitTime: *FILETIME,
            lpKernelTime: *FILETIME,
            lpUserTime: *FILETIME,
        ) callconv(.winapi) windows.BOOL;
        extern "kernel32" fn K32GetProcessMemoryInfo(
            process: windows.HANDLE,
            counters: *PROCESS_MEMORY_COUNTERS_EX,
            cb: windows.DWORD,
        ) callconv(.winapi) windows.BOOL;
    }
else
    struct {};

const macos_process = if (builtin.os.tag == .macos)
    struct {
        pub const integer_t = c_int;
        pub const natural_t = c_uint;
        pub const mach_port_t = natural_t;
        pub const mach_msg_type_number_t = natural_t;
        pub const kern_return_t = c_int;

        pub const time_value_t = extern struct {
            seconds: integer_t,
            microseconds: integer_t,
        };

        pub const mach_task_basic_info_data_t = extern struct {
            virtual_size: u64,
            resident_size: u64,
            resident_size_max: u64,
            user_time: time_value_t,
            system_time: time_value_t,
            policy: integer_t,
            suspend_count: integer_t,
        };

        pub const proc_taskinfo = extern struct {
            pti_virtual_size: u64,
            pti_resident_size: u64,
            pti_total_user: u64,
            pti_total_system: u64,
            pti_threads_user: u64,
            pti_threads_system: u64,
            pti_policy: i32,
            pti_faults: i32,
            pti_pageins: i32,
            pti_cow_faults: i32,
            pti_messages_sent: i32,
            pti_messages_received: i32,
            pti_syscalls_mach: i32,
            pti_syscalls_unix: i32,
            pti_csw: i32,
            pti_threadnum: i32,
            pti_numrunning: i32,
            pti_priority: i32,
        };

        pub const PROC_PIDLISTFDS: c_int = 1;
        pub const PROC_PIDTASKINFO: c_int = 4;
        pub const proc_fdinfo = extern struct {
            proc_fd: i32,
            proc_fdtype: u32,
        };
        extern "c" fn proc_pidinfo(pid: c_int, flavor: c_int, arg: u64, buffer: ?*anyopaque, buffer_size: c_int) c_int;

        pub const KERN_SUCCESS: kern_return_t = 0;
        pub const MACH_TASK_BASIC_INFO: integer_t = 20;
        pub const MACH_TASK_BASIC_INFO_COUNT: mach_msg_type_number_t = @sizeOf(mach_task_basic_info_data_t) / @sizeOf(natural_t);

        extern "c" var mach_task_self_: mach_port_t;
        extern "c" fn task_info(
            target_task: mach_port_t,
            flavor: integer_t,
            task_info_out: [*]integer_t,
            task_info_out_cnt: *mach_msg_type_number_t,
        ) kern_return_t;
    }
else
    struct {};

pub const ProcessMemoryStats = struct {
    resident_bytes: u64,
    /// OS high-water mark over this process lifetime.
    peak_resident_bytes: u64,
    /// Virtual address space on Linux/macOS; private committed bytes on Windows.
    virtual_bytes: u64,
};

pub const ProcessFdStats = struct {
    open_count: u64,
    soft_limit: u64,
    hard_limit: u64,
};

pub const ProcessThreadStats = struct {
    thread_count: u64,
};

pub const ProcessCpuStats = struct {
    user_ns: u64,
    system_ns: u64,

    /// Preserve the sum even when each platform counter has saturated at u64.
    pub fn totalNs(self: ProcessCpuStats) u128 {
        return @as(u128, self.user_ns) + self.system_ns;
    }
};

const linux_process = if (builtin.os.tag == .linux)
    struct {
        extern "c" fn sysconf(name: c_int) c_long;

        // Linux uses 2 for _SC_CLK_TCK in glibc and musl.
        pub const SC_CLK_TCK: c_int = 2;
    }
else
    struct {};

var clock_ticks_per_second: compat_atomic.Value(u64) = compat_atomic.Value(u64).init(0);
var clock_ticks_mutex: std.Io.Mutex = .init;

pub fn logicalCpuCount() usize {
    return std.Thread.getCpuCount() catch 1;
}

pub const ProcessStatus = struct {
    memory: anyerror!ProcessMemoryStats,
    threads: anyerror!ProcessThreadStats,
};

/// Field errors remain independent; Linux reads the shared status file once.
/// File access errors are returned directly. The result owns no allocated memory.
pub fn readProcessStatus(io: std.Io) !ProcessStatus {
    return switch (builtin.os.tag) {
        .linux => readProcessStatusLinux(io),
        .windows => .{ .memory = readProcessMemoryWindows(), .threads = readProcessThreadsWindows() },
        .macos => .{ .memory = readProcessMemoryMacos(), .threads = readProcessThreadsMacos() },
        else => error.UnsupportedPlatform,
    };
}

pub fn readProcessFd(io: std.Io) !ProcessFdStats {
    return switch (builtin.os.tag) {
        .linux => readProcessFdLinux(io),
        .macos => readProcessFdMacos(),
        else => error.UnsupportedPlatform,
    };
}

pub fn readProcessCpu(io: std.Io) !ProcessCpuStats {
    return switch (builtin.os.tag) {
        .linux => readProcessCpuLinux(io),
        .windows => readProcessCpuWindows(),
        .macos => readProcessCpuMacos(),
        else => error.UnsupportedPlatform,
    };
}

fn readProcessStatusLinux(io: std.Io) !ProcessStatus {
    var buf: [8192]u8 = undefined;
    const status = try readSmallFile(io, "/proc/self/status", &buf);
    return .{
        .memory = parseProcStatus(status),
        .threads = parseProcThreads(status),
    };
}

fn readProcessCpuLinux(io: std.Io) !ProcessCpuStats {
    var buf: [4096]u8 = undefined;
    const stat = try readSmallFile(io, "/proc/self/stat", &buf);
    return parseProcStatWithClockTicks(stat, try clockTicksPerSecond());
}

fn readProcessFdLinux(io: std.Io) !ProcessFdStats {
    var dir = try std.Io.Dir.openDirAbsolute(io, "/proc/self/fd", .{ .iterate = true });
    defer dir.close(io);

    const limits = try std.posix.getrlimit(.NOFILE);
    var open_count: u64 = 0;
    var it = dir.iterate();
    while (try it.next(io)) |_| {
        open_count += 1;
    }

    // Exclude the descriptor opened to enumerate /proc/self/fd.
    if (open_count != 0) open_count -= 1;

    return .{
        .open_count = open_count,
        .soft_limit = normalizeRlimit(limits.cur),
        .hard_limit = normalizeRlimit(limits.max),
    };
}

fn readProcessMemoryWindows() !ProcessMemoryStats {
    var counters = std.mem.zeroes(windows_process.PROCESS_MEMORY_COUNTERS_EX);
    counters.cb = @sizeOf(windows_process.PROCESS_MEMORY_COUNTERS_EX);
    const handle = windows_process.GetCurrentProcess();
    if (windows_process.K32GetProcessMemoryInfo(handle, &counters, @sizeOf(windows_process.PROCESS_MEMORY_COUNTERS_EX)) == .FALSE) {
        return error.ProcessQueryFailed;
    }

    return .{
        .resident_bytes = counters.WorkingSetSize,
        .peak_resident_bytes = counters.PeakWorkingSetSize,
        .virtual_bytes = counters.PrivateUsage,
    };
}

fn readProcessThreadsWindows() !ProcessThreadStats {
    const windows = std.os.windows;
    const snapshot = windows_process.CreateToolhelp32Snapshot(windows_process.TH32CS_SNAPPROCESS, 0);
    if (snapshot == windows.INVALID_HANDLE_VALUE) return error.ProcessQueryFailed;
    defer windows.CloseHandle(snapshot);

    var entry: windows_process.PROCESSENTRY32W = std.mem.zeroes(windows_process.PROCESSENTRY32W);
    entry.dwSize = @sizeOf(windows_process.PROCESSENTRY32W);
    const pid = windows.GetCurrentProcessId();
    var found = windows_process.Process32FirstW(snapshot, &entry);
    while (found != .FALSE) : (found = windows_process.Process32NextW(snapshot, &entry)) {
        if (entry.th32ProcessID == pid) return .{ .thread_count = entry.cntThreads };
    }
    return error.ProcessQueryFailed;
}

fn readProcessCpuWindows() !ProcessCpuStats {
    var creation: windows_process.FILETIME = undefined;
    var exit: windows_process.FILETIME = undefined;
    var kernel: windows_process.FILETIME = undefined;
    var user: windows_process.FILETIME = undefined;

    const handle = windows_process.GetCurrentProcess();
    if (windows_process.GetProcessTimes(handle, &creation, &exit, &kernel, &user) == .FALSE) {
        return error.ProcessQueryFailed;
    }

    return .{
        .user_ns = filetimeToNs(user),
        .system_ns = filetimeToNs(kernel),
    };
}

fn readProcessMemoryMacos() !ProcessMemoryStats {
    const info = try readMachTaskBasicInfo();
    return .{
        .resident_bytes = info.resident_size,
        .peak_resident_bytes = info.resident_size_max,
        .virtual_bytes = info.virtual_size,
    };
}

fn readProcessThreadsMacos() !ProcessThreadStats {
    var info: macos_process.proc_taskinfo = undefined;
    const size = @sizeOf(macos_process.proc_taskinfo);
    if (macos_process.proc_pidinfo(std.c.getpid(), macos_process.PROC_PIDTASKINFO, 0, &info, size) != size) return error.ProcessQueryFailed;
    return .{ .thread_count = @intCast(info.pti_threadnum) };
}

fn readProcessFdMacos() !ProcessFdStats {
    const bytes = macos_process.proc_pidinfo(std.c.getpid(), macos_process.PROC_PIDLISTFDS, 0, null, 0);
    if (bytes < 0) return error.ProcessQueryFailed;
    const limits = try std.posix.getrlimit(.NOFILE);
    return .{
        .open_count = @intCast(@divTrunc(bytes, @as(c_int, @sizeOf(macos_process.proc_fdinfo)))),
        .soft_limit = normalizeRlimit(limits.cur),
        .hard_limit = normalizeRlimit(limits.max),
    };
}

fn readProcessCpuMacos() !ProcessCpuStats {
    // MACH_TASK_BASIC_INFO accounts only for terminated threads' CPU time.
    var usage: std.posix.rusage = undefined;
    if (std.posix.system.getrusage(std.posix.rusage.SELF, &usage) != 0) return error.ProcessQueryFailed;
    return .{
        .user_ns = timevalToNs(usage.utime),
        .system_ns = timevalToNs(usage.stime),
    };
}

fn readSmallFile(io: std.Io, path: []const u8, buf: []u8) ![]const u8 {
    const file = try std.Io.Dir.openFileAbsolute(io, path, .{});
    defer file.close(io);
    const used = try file.readPositionalAll(io, buf, 0);
    if (used == buf.len) {
        var extra: [1]u8 = undefined;
        if (try file.readPositionalAll(io, &extra, @intCast(used)) != 0) return error.FileTooBig;
    }
    return buf[0..used];
}

pub fn parseProcStatus(content: []const u8) !ProcessMemoryStats {
    var resident_bytes: ?u64 = null;
    var peak_resident_bytes: ?u64 = null;
    var virtual_bytes: ?u64 = null;

    var lines = std.mem.splitScalar(u8, content, '\n');
    while (lines.next()) |line| {
        if (std.mem.startsWith(u8, line, "VmRSS:")) {
            resident_bytes = try parseKbLine(line["VmRSS:".len..]);
            continue;
        }
        if (std.mem.startsWith(u8, line, "VmHWM:")) {
            peak_resident_bytes = try parseKbLine(line["VmHWM:".len..]);
            continue;
        }
        if (std.mem.startsWith(u8, line, "VmSize:")) {
            virtual_bytes = try parseKbLine(line["VmSize:".len..]);
        }
    }

    return .{
        .resident_bytes = resident_bytes orelse return error.InvalidProcStatus,
        .peak_resident_bytes = peak_resident_bytes orelse return error.InvalidProcStatus,
        .virtual_bytes = virtual_bytes orelse return error.InvalidProcStatus,
    };
}

pub fn parseProcThreads(content: []const u8) !ProcessThreadStats {
    var lines = std.mem.splitScalar(u8, content, '\n');
    while (lines.next()) |line| {
        if (std.mem.startsWith(u8, line, "Threads:")) {
            const thread_count = try parseScalarLine(line["Threads:".len..]);
            return .{ .thread_count = thread_count };
        }
    }
    return error.InvalidProcStatus;
}

fn parseKbLine(content: []const u8) !u64 {
    var fields = std.mem.tokenizeAny(u8, content, &std.ascii.whitespace);
    const value = fields.next() orelse return error.InvalidProcStatus;
    const unit = fields.next() orelse return error.InvalidProcStatus;
    if (!std.mem.eql(u8, unit, "kB") or fields.next() != null) return error.InvalidProcStatus;
    return std.math.mul(u64, try parseScalarLine(value), 1024);
}

fn parseScalarLine(content: []const u8) !u64 {
    const value = std.mem.trim(u8, content, &std.ascii.whitespace);
    if (value.len == 0) return error.InvalidProcStatus;
    for (value) |byte| {
        if (!std.ascii.isDigit(byte)) return error.InvalidProcStatus;
    }
    return std.fmt.parseUnsigned(u64, value, 10);
}

fn normalizeRlimit(limit: std.posix.rlim_t) u64 {
    if (limit == std.math.maxInt(std.posix.rlim_t)) return std.math.maxInt(u64);
    return @intCast(limit);
}

pub fn parseProcStatWithClockTicks(content: []const u8, hz: u64) !ProcessCpuStats {
    if (hz == 0) return error.InvalidClockFrequency;
    const close_paren = std.mem.findScalarLast(u8, content, ')') orelse return error.InvalidProcStat;
    var fields = std.mem.tokenizeAny(u8, content[close_paren + 1 ..], " \t\n");
    // Fields 14 and 15 follow the process name (field 2) and eleven other fields.
    for (0..11) |_| _ = fields.next() orelse return error.InvalidProcStat;
    const user = try std.fmt.parseUnsigned(u64, fields.next() orelse return error.InvalidProcStat, 10);
    const system = try std.fmt.parseUnsigned(u64, fields.next() orelse return error.InvalidProcStat, 10);
    return .{ .user_ns = ticksToNs(user, hz), .system_ns = ticksToNs(system, hz) };
}

fn ticksToNs(ticks: u64, hz: u64) u64 {
    const value: u128 = (@as(u128, ticks) * std.time.ns_per_s) / @as(u128, hz);
    return @intCast(@min(value, @as(u128, std.math.maxInt(u64))));
}

fn filetimeToNs(filetime: windows_process.FILETIME) u64 {
    const ticks_100ns = (@as(u64, filetime.dwHighDateTime) << 32) | @as(u64, filetime.dwLowDateTime);
    const value: u128 = @as(u128, ticks_100ns) * 100;
    return @intCast(@min(value, @as(u128, std.math.maxInt(u64))));
}

fn timevalToNs(value: std.posix.timeval) u64 {
    const seconds_ns = @as(i128, value.sec) * std.time.ns_per_s;
    const microseconds_ns = @as(i128, value.usec) * std.time.ns_per_us;
    const total_ns = seconds_ns + microseconds_ns;
    if (total_ns <= 0) return 0;
    return @intCast(@min(@as(u128, @intCast(total_ns)), @as(u128, std.math.maxInt(u64))));
}

fn readMachTaskBasicInfo() !macos_process.mach_task_basic_info_data_t {
    var info = std.mem.zeroes(macos_process.mach_task_basic_info_data_t);
    var count = macos_process.MACH_TASK_BASIC_INFO_COUNT;
    const rc = macos_process.task_info(
        macos_process.mach_task_self_,
        macos_process.MACH_TASK_BASIC_INFO,
        @ptrCast(&info),
        &count,
    );
    if (rc != macos_process.KERN_SUCCESS or count < macos_process.MACH_TASK_BASIC_INFO_COUNT) {
        return error.ProcessQueryFailed;
    }
    return info;
}

fn clockTicksPerSecond() !u64 {
    const cached = clock_ticks_per_second.load(.monotonic);
    if (cached != 0) return cached;

    clock_ticks_mutex.lockUncancelable(std.Options.debug_io);
    defer clock_ticks_mutex.unlock(std.Options.debug_io);

    const cached_again = clock_ticks_per_second.load(.monotonic);
    if (cached_again != 0) return cached_again;

    if (builtin.os.tag != .linux) return error.UnsupportedPlatform;

    const value = linux_process.sysconf(linux_process.SC_CLK_TCK);
    if (value <= 0) return error.InvalidClockFrequency;
    const hz: u64 = @intCast(value);
    clock_ticks_per_second.store(hz, .monotonic);
    return hz;
}
