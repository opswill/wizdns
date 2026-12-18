// Cross-platform clocks, timezone conversion and strict date/time configuration parsing.
const std = @import("std");
const compat_atomic = @import("atomic.zig");
const builtin = @import("builtin");
const console = @import("console.zig");

/// 时区配置语法（收敛版）
///
/// 目标：减少歧义、跨平台一致。
///
/// - Linux/macOS：支持 IANA 时区名（必须包含 '/'，例如 "Asia/Shanghai"）或 "UTC±HH:MM"。
/// - Windows：仅支持 "UTC±HH:MM"（以及 "UTC"/"GMT"）。
/// - 不支持 POSIX TZ（如 "CST-8"/"EST5EDT"）与 zoneinfo 绝对路径。
const TimezoneConfig = struct {
    const Kind = enum { fixed_offset, iana_name };

    kind: Kind,
    /// fixed_offset：东区为正，西区为负；单位秒。
    offset_seconds: i32 = 0,
    /// iana_name：例如 "Asia/Shanghai"。
    name: []const u8 = "",
};

pub fn isSafeIanaName(tz: []const u8) bool {
    if (tz.len == 0 or tz[0] == '/' or tz[tz.len - 1] == '/') return false;
    var segments: usize = 0;
    var it = std.mem.splitScalar(u8, tz, '/');
    while (it.next()) |seg| {
        if (seg.len == 0 or seg[0] == '.') return false;
        if (std.mem.eql(u8, seg, ".") or std.mem.eql(u8, seg, "..")) return false;
        for (seg) |ch| {
            const ok = std.ascii.isAlphanumeric(ch) or ch == '_' or ch == '-' or ch == '+' or ch == '.';
            if (!ok) return false;
        }
        segments += 1;
    }
    return segments >= 2;
}

fn isIanaName(tz: []const u8) bool {
    return isSafeIanaName(tz);
}

// Fixed-width date/time fields must not accept integer signs or separators.
fn parseDecimalDigits(comptime T: type, bytes: []const u8) !T {
    for (bytes) |byte| if (!std.ascii.isDigit(byte)) return error.InvalidCharacter;
    return std.fmt.parseUnsigned(T, bytes, 10);
}

fn parseUtcOffsetSeconds(tz: []const u8) !?i32 {
    // 支持："UTC"/"GMT"/"UTC+08:00"/"UTC-07:00"/"GMT+00:00"
    if (tz.len == 0) return error.InvalidTimezoneFormat;

    if (std.mem.eql(u8, tz, "UTC") or std.mem.eql(u8, tz, "GMT")) {
        return 0;
    }

    if (!std.mem.startsWith(u8, tz, "UTC") and !std.mem.startsWith(u8, tz, "GMT")) return null;

    const rest = tz[3..];
    if (rest.len == 0) return 0;
    if (rest.len != 6) return error.InvalidTimezoneFormat;

    const sign_ch = rest[0];
    if (sign_ch != '+' and sign_ch != '-') return error.InvalidTimezoneFormat;
    if (rest[3] != ':') return error.InvalidTimezoneFormat;

    const hh = parseDecimalDigits(u8, rest[1..3]) catch return error.InvalidTimezoneFormat;
    const mm = parseDecimalDigits(u8, rest[4..6]) catch return error.InvalidTimezoneFormat;
    if (hh > 23 or mm > 59) return error.InvalidTimezoneFormat;

    const total: i32 = @intCast(@as(u32, hh) * 3600 + @as(u32, mm) * 60);
    return if (sign_ch == '-') -total else total;
}

fn parseTimezoneConfig(tz: []const u8) !TimezoneConfig {
    if (try parseUtcOffsetSeconds(tz)) |off| {
        return .{ .kind = .fixed_offset, .offset_seconds = off };
    }

    // 非 UTC±offset：Linux/macOS 允许 IANA 名，Windows 禁止。
    if (builtin.os.tag == .windows) return error.InvalidTimezoneFormat;

    if (!isIanaName(tz)) return error.InvalidTimezoneFormat;
    return .{ .kind = .iana_name, .name = tz };
}

/// 校验 timezone 字符串是否符合当前平台支持的“收敛语法”。
///
/// 说明：此函数只做语法/平台约束校验（不做 zoneinfo 文件存在性检查）。
pub fn validateTimezoneConfigSyntax(tz: []const u8) !void {
    _ = try parseTimezoneConfig(tz);
}

// Zig 0.16 的 std.os.windows 不再稳定暴露所有 Win32 类型别名。
// 这里直接声明我们需要的最小 Win32 API，避免依赖 stdlib 内部结构。
const windows_time = if (builtin.os.tag == .windows)
    struct {
        const SYSTEMTIME = extern struct {
            wYear: u16,
            wMonth: u16,
            wDayOfWeek: u16,
            wDay: u16,
            wHour: u16,
            wMinute: u16,
            wSecond: u16,
            wMilliseconds: u16,
        };

        extern "kernel32" fn SystemTimeToTzSpecificLocalTime(
            lpTimeZoneInformation: ?*const TIME_ZONE_INFORMATION,
            lpUniversalTime: *const SYSTEMTIME,
            lpLocalTime: *SYSTEMTIME,
        ) callconv(.winapi) i32;

        const FILETIME = extern struct {
            dwLowDateTime: u32,
            dwHighDateTime: u32,
        };

        extern "kernel32" fn GetSystemTimeAsFileTime(lpFileTime: *FILETIME) callconv(.winapi) void;

        // GetTimeZoneInformation
        const TIME_ZONE_INFORMATION = extern struct {
            Bias: i32,
            StandardName: [32]u16,
            StandardDate: SYSTEMTIME,
            StandardBias: i32,
            DaylightName: [32]u16,
            DaylightDate: SYSTEMTIME,
            DaylightBias: i32,
        };

        extern "kernel32" fn GetTimeZoneInformation(lpTimeZoneInformation: *TIME_ZONE_INFORMATION) callconv(.winapi) u32;

        // QueryPerformanceCounter/Frequency：用于获取高精度单调时钟。
        // Zig 的 std.time.Instant 在 Windows 下 timestamp 单位不是纳秒。
        // 为了让上层（例如 logger 的 +Xms）跨平台尺度一致，这里显式换算为纳秒。
        extern "kernel32" fn QueryPerformanceCounter(lpPerformanceCount: *i64) callconv(.winapi) i32;
        extern "kernel32" fn QueryPerformanceFrequency(lpFrequency: *i64) callconv(.winapi) i32;

        // SleepEx：用于跨平台 sleepNs 的 Windows 实现。
        // Zig 0.16 的 std.os.windows.kernel32 不再稳定暴露所有符号，
        // 所以这里显式声明需要的 API，避免随 stdlib 结构变化而编译失败。
        extern "kernel32" fn SleepEx(dwMilliseconds: u32, bAlertable: i32) callconv(.winapi) u32;
        extern "kernel32" fn GetEnvironmentVariableW(
            lpName: [*:0]const u16,
            lpBuffer: [*]u16,
            nSize: u32,
        ) callconv(.winapi) u32;

        pub const TIME_ZONE_ID_INVALID: u32 = 0xFFFFFFFF;
        pub const TIME_ZONE_ID_UNKNOWN: u32 = 0;
        pub const TIME_ZONE_ID_STANDARD: u32 = 1;
        pub const TIME_ZONE_ID_DAYLIGHT: u32 = 2;
    }
else
    struct {};

/// 本地日历时间；负年份不可表示。
pub const LocalTime = struct {
    year: u32,
    month: u8,
    day: u8,
    hour: u8,
    minute: u8,
    second: u8,
};

/// Configuration-owned timezone; immutable after init and safe for concurrent reads.
pub const Timezone = union(enum) {
    system,
    fixed: i32,
    iana: struct { name: []const u8, zone: tzlib.TZInfo },

    /// The name borrows configuration storage; IANA data owns allocator allocations.
    pub fn init(allocator: std.mem.Allocator, name: []const u8) !Timezone {
        const cfg = try parseTimezoneConfig(name);
        return switch (cfg.kind) {
            .fixed_offset => .{ .fixed = cfg.offset_seconds },
            .iana_name => .{ .iana = .{ .name = name, .zone = try tzlib.loadTimeZoneByName(allocator, name) } },
        };
    }

    pub fn deinit(self: Timezone) void {
        if (self == .iana) self.iana.zone.deinit();
    }

    pub fn eql(self: Timezone, other: Timezone) bool {
        return switch (self) {
            .system => other == .system,
            .fixed => |offset| other == .fixed and other.fixed == offset,
            .iana => |value| other == .iana and std.mem.eql(u8, value.name, other.iana.name),
        };
    }

    pub fn localAt(self: Timezone, epoch_seconds: i64) !LocalTime {
        return switch (self) {
            .system => getLocalTimeAtEpochSeconds(epoch_seconds),
            .fixed => |offset| localTimeFromTzTime(try tzlib.timeFromEpoch(try std.math.add(i64, epoch_seconds, offset))),
            .iana => |value| localTimeFromTzTime(try tzlib.timeFromEpoch((try value.zone.adjust(epoch_seconds)).timestamp)),
        };
    }
};

const SystemTimezone = union(enum) {
    os_native,
    fixed: i32,
    iana: tzlib.TZInfo,
};

var system_timezone_mutex: std.Io.Mutex = .init;
var system_timezone_ready: std.atomic.Value(bool) = .init(false);
var system_timezone: SystemTimezone = .os_native;

fn readTzEnv(buf: []u8) ?[]const u8 {
    if (builtin.os.tag == .windows) {
        var wbuf: [128]u16 = undefined;
        const name = std.unicode.utf8ToUtf16LeStringLiteral("TZ");
        const n = windows_time.GetEnvironmentVariableW(name, &wbuf, wbuf.len);
        if (n == 0 or n >= wbuf.len) return null;
        const len = std.unicode.utf16LeToUtf8(buf, wbuf[0..n]) catch return null;
        return if (len == 0) null else buf[0..len];
    }

    const raw = std.c.getenv("TZ") orelse return null;
    const slice = std.mem.sliceTo(raw, 0);
    if (slice.len == 0 or slice.len > buf.len) return null;
    @memcpy(buf[0..slice.len], slice);
    return buf[0..slice.len];
}

fn resolveTzEnv(allocator: std.mem.Allocator, value: []const u8) ?SystemTimezone {
    const trimmed = if (value[0] == ':') value[1..] else value;
    if (trimmed.len == 0) return null;

    const cfg = parseTimezoneConfig(trimmed) catch |err| {
        console.print("忽略不支持的 TZ 环境变量 '{s}': {}\n", .{ value, err });
        return null;
    };
    return switch (cfg.kind) {
        .fixed_offset => .{ .fixed = cfg.offset_seconds },
        .iana_name => .{
            .iana = tzlib.loadTimeZoneByName(allocator, cfg.name) catch |err| {
                console.print("加载 TZ 环境变量时区 '{s}' 失败: {}，将回退到系统默认时区\n", .{ value, err });
                return null;
            },
        },
    };
}

// Published once and retained for the process lifetime.
// Checks TZ first (converged syntax), then falls back to OS local timezone (/etc/localtime or Win32; UTC if absent).
fn getSystemTimezone() !*const SystemTimezone {
    if (system_timezone_ready.load(.acquire)) return &system_timezone;
    system_timezone_mutex.lockUncancelable(std.Options.debug_io);
    defer system_timezone_mutex.unlock(std.Options.debug_io);
    if (!system_timezone_ready.load(.monotonic)) {
        var env_buf: [256]u8 = undefined;
        if (readTzEnv(&env_buf)) |env_value| {
            if (resolveTzEnv(std.heap.page_allocator, env_value)) |resolved| {
                system_timezone = resolved;
                system_timezone_ready.store(true, .release);
                return &system_timezone;
            }
        }

        if (builtin.os.tag == .windows) {
            system_timezone = .os_native;
        } else if (tzlib.loadTimeZoneByName(std.heap.page_allocator, null)) |loaded| {
            system_timezone = .{ .iana = loaded };
        } else |err| switch (err) {
            error.FileNotFound => system_timezone = .os_native,
            else => return err,
        }
        system_timezone_ready.store(true, .release);
    }
    return &system_timezone;
}

/// Monotonic nanoseconds for timeouts and interval measurements.
pub fn monotonicNs() u64 {
    return switch (builtin.os.tag) {
        .windows => windowsMonotonicNsFromQpc(),
        else => blk: {
            const ts = std.Io.Clock.awake.now(std.Options.debug_io);
            const ns_i96 = ts.toNanoseconds();
            if (ns_i96 <= 0) break :blk 1;
            const ns_u128: u128 = @intCast(ns_i96);
            const clamped_ns: u128 = @min(ns_u128, @as(u128, std.math.maxInt(u64)));
            break :blk @as(u64, @intCast(clamped_ns));
        },
    };
}

// Windows QPC 频率缓存：避免每次 monotonicNs() 都调用 QueryPerformanceFrequency。
var qpc_freq_hz: compat_atomic.Value(u64) = compat_atomic.Value(u64).init(0);
var qpc_init_mutex: std.Io.Mutex = .init;

fn getQpcFreqHz() u64 {
    const cached = qpc_freq_hz.load(.monotonic);
    if (cached != 0) return cached;

    qpc_init_mutex.lockUncancelable(std.Options.debug_io);
    defer qpc_init_mutex.unlock(std.Options.debug_io);

    const cached2 = qpc_freq_hz.load(.monotonic);
    if (cached2 != 0) return cached2;

    if (builtin.os.tag != .windows) return 0;

    var freq_i64: i64 = 0;
    const ok = windows_time.QueryPerformanceFrequency(&freq_i64);
    if (ok == 0 or freq_i64 <= 0) return 0;

    const freq: u64 = @intCast(freq_i64);
    qpc_freq_hz.store(freq, .monotonic);
    return freq;
}

fn windowsMonotonicNsFromQpc() u64 {
    if (builtin.os.tag != .windows) return 1;

    var counter_i64: i64 = 0;
    const ok = windows_time.QueryPerformanceCounter(&counter_i64);
    if (ok == 0 or counter_i64 <= 0) return 1;

    const freq = getQpcFreqHz();
    if (freq == 0) return 1;

    const ticks: u64 = @intCast(counter_i64);
    const ns: u128 = (@as(u128, ticks) * @as(u128, std.time.ns_per_s)) / @as(u128, freq);
    return @max(@as(u64, 1), @as(u64, @intCast(@min(ns, @as(u128, std.math.maxInt(u64))))));
}

/// Unix Epoch 秒（wall clock）。
///
/// 仅用于日志/本地时间转换等；不要用于超时。
pub fn epochSeconds() i64 {
    if (builtin.os.tag == .windows) {
        // Windows: FILETIME 是自 1601-01-01 以来的 100ns tick。
        // Unix epoch (1970-01-01) 与 Windows epoch 相差 11644473600 秒。
        var ft: windows_time.FILETIME = undefined;
        windows_time.GetSystemTimeAsFileTime(&ft);
        const ticks: u64 = (@as(u64, ft.dwHighDateTime) << 32) | @as(u64, ft.dwLowDateTime);
        const seconds_since_1601: i64 = @intCast(ticks / 10_000_000);
        return seconds_since_1601 - 11_644_473_600;
    }

    // Zig 0.16：std.posix.clock_gettime 已不再作为公开 API；统一走 std.Io.Clock.real。
    const ts = std.Io.Clock.real.now(std.Options.debug_io);
    return ts.toSeconds();
}

/// 将纳秒时长向上取整为 poll 使用的毫秒超时。
pub fn pollTimeoutMs(duration_ns: u64) i32 {
    const milliseconds = duration_ns / std.time.ns_per_ms + @intFromBool(duration_ns % std.time.ns_per_ms != 0);
    return @intCast(@min(milliseconds, @as(u64, std.math.maxInt(i32))));
}

/// 休眠指定纳秒。
///
/// - POSIX：nanosleep（处理 EINTR）
/// - Windows：SleepEx（毫秒粒度，向上取整）
pub fn sleepNs(ns: u64) void {
    if (ns == 0) return;

    if (builtin.os.tag == .windows) {
        const milliseconds = ns / std.time.ns_per_ms + @intFromBool(ns % std.time.ns_per_ms != 0);
        // Avoid Win32 INFINITE (0xFFFFFFFF) which sleeps forever.
        const ms: u32 = @intCast(@min(milliseconds, @as(u64, std.math.maxInt(u32) - 1)));
        _ = windows_time.SleepEx(ms, 0);
        return;
    }

    var req: std.posix.timespec = .{
        .sec = @intCast(ns / std.time.ns_per_s),
        .nsec = @intCast(ns % std.time.ns_per_s),
    };

    while (true) {
        const rc = std.posix.system.nanosleep(&req, &req);
        switch (std.posix.errno(rc)) {
            .SUCCESS => return,
            .INTR => continue,
            else => return,
        }
    }
}

/// 获取系统本地时区的当前时间
pub fn getLocalTime() LocalTime {
    return getLocalTimeAtEpochSeconds(epochSeconds()) catch |err| {
        // platform.compat 层不依赖 application logger，统一使用底层 stderr 输出兜底信息。
        console.print("获取本地时间失败: {}\n", .{err});
        return .{
            .year = 1970,
            .month = 1,
            .day = 1,
            .hour = 0,
            .minute = 0,
            .second = 0,
        };
    };
}

fn windowsLocalTimeAtEpochSeconds(epoch_seconds: i64) !LocalTime {
    if (builtin.os.tag != .windows) unreachable;
    const utc = try tzlib.timeFromEpoch(epoch_seconds);
    if (utc.year < 1601 or utc.year > 30827) return error.TimeOutOfRange;
    var utc_st: windows_time.SYSTEMTIME = .{
        .wYear = @intCast(utc.year),
        .wMonth = @intCast(@backingInt(utc.month)),
        .wDayOfWeek = 0,
        .wDay = @intCast(utc.day),
        .wHour = @intCast(utc.hour),
        .wMinute = @intCast(utc.minute),
        .wSecond = @intCast(utc.second),
        .wMilliseconds = 0,
    };
    var st: windows_time.SYSTEMTIME = undefined;
    if (windows_time.SystemTimeToTzSpecificLocalTime(null, &utc_st, &st) == 0) {
        return error.TimezoneConversionFailed;
    }
    return .{
        .year = st.wYear,
        .month = @intCast(st.wMonth),
        .day = @intCast(st.wDay),
        .hour = @intCast(st.wHour),
        .minute = @intCast(st.wMinute),
        .second = @intCast(st.wSecond),
    };
}

fn windowsTimezoneOffsetSeconds() i32 {
    if (builtin.os.tag != .windows) unreachable;
    var tzi: windows_time.TIME_ZONE_INFORMATION = undefined;
    const id = windows_time.GetTimeZoneInformation(&tzi);
    if (id == windows_time.TIME_ZONE_ID_INVALID) return 0;

    var bias_minutes: i32 = tzi.Bias;
    switch (id) {
        windows_time.TIME_ZONE_ID_DAYLIGHT => bias_minutes += tzi.DaylightBias,
        windows_time.TIME_ZONE_ID_STANDARD => bias_minutes += tzi.StandardBias,
        windows_time.TIME_ZONE_ID_UNKNOWN => {},
        else => {},
    }
    return -bias_minutes * 60;
}

/// 将 Unix Epoch 秒转换为系统本地时间。
/// 数值溢出返回 Overflow；年份超出日历或目标平台表示范围返回 TimeOutOfRange。
pub fn getLocalTimeAtEpochSeconds(epoch_seconds: i64) !LocalTime {
    const tz = try getSystemTimezone();
    return switch (tz.*) {
        .fixed => |offset| localTimeFromTzTime(try tzlib.timeFromEpoch(try std.math.add(i64, epoch_seconds, offset))),
        .iana => |zone| localTimeFromTzTime(try tzlib.timeFromEpoch((try zone.adjust(epoch_seconds)).timestamp)),
        .os_native => if (builtin.os.tag == .windows)
            windowsLocalTimeAtEpochSeconds(epoch_seconds)
        else
            localTimeFromTzTime(try tzlib.timeFromEpoch(epoch_seconds)),
    };
}

fn localTimeFromTzTime(dt: tzlib.Time) !LocalTime {
    return .{
        .year = std.math.cast(u32, dt.year) orelse return error.TimeOutOfRange,
        .month = @intCast(@backingInt(dt.month)),
        .day = @intCast(dt.day),
        .hour = @intCast(dt.hour),
        .minute = @intCast(dt.minute),
        .second = @intCast(dt.second),
    };
}

/// 获取当前系统时区偏移（秒）；读取失败时返回 0。
pub fn getTimezoneOffsetSeconds() i32 {
    const tz = getSystemTimezone() catch return 0;
    return switch (tz.*) {
        .fixed => |offset| offset,
        .iana => |zone| blk: {
            const now = epochSeconds();
            const adjusted = zone.adjust(now) catch return 0;
            break :blk @intCast(adjusted.timestamp - now);
        },
        .os_native => if (builtin.os.tag == .windows)
            windowsTimezoneOffsetSeconds()
        else
            0,
    };
}

/// Formats Unix epoch seconds in the current local timezone offset (`YYYY-MM-DD HH:MM:SS +08:00`).
pub fn formatEpochSecondsLocal(buf: []u8, epoch_seconds: i64) ![]const u8 {
    const offset_seconds = getTimezoneOffsetSeconds();
    const sign: u8 = if (offset_seconds >= 0) '+' else '-';
    const abs_offset: u32 = @abs(offset_seconds);
    const abs_hours = abs_offset / 3600;
    const abs_mins = (abs_offset % 3600) / 60;

    const local = try localTimeFromTzTime(try tzlib.timeFromEpoch(try std.math.add(i64, epoch_seconds, offset_seconds)));

    return std.mem.print(buf, "{d:0>4}-{d:0>2}-{d:0>2} {d:0>2}:{d:0>2}:{d:0>2} {c}{d:0>2}:{d:0>2}", .{
        local.year,
        local.month,
        local.day,
        local.hour,
        local.minute,
        local.second,
        sign,
        abs_hours,
        abs_mins,
    });
}

/// Formats a timezone offset in seconds as `+08:00`.
pub fn formatTimezoneOffset(buf: []u8, offset_seconds: i32) ![]const u8 {
    const sign: u8 = if (offset_seconds >= 0) '+' else '-';
    const abs_offset: u32 = @abs(offset_seconds);
    const abs_hours = abs_offset / 3600;
    const abs_mins = (abs_offset % 3600) / 60;
    return std.mem.print(buf, "{c}{d:0>2}:{d:0>2}", .{ sign, abs_hours, abs_mins });
}

/// 获取当前系统本地时区偏移字符串，格式为 `+08:00`。
pub fn formatCurrentTimezoneOffset(buf: []u8) ![]const u8 {
    return formatTimezoneOffset(buf, getTimezoneOffsetSeconds());
}

// ============================================================================
// 辅助函数（兼容现有代码）
// ============================================================================

/// 计算从 Unix Epoch (1970-01-01) 到指定日期的天数
pub fn daysFromEpoch(year: u32, month: u8, day: u8) i64 {
    // 改为复用同文件 tzlib 的纯整数 civil->days 转换，避免浮点精度风险。
    const date: tzlib.Date = .{
        .year = @intCast(year),
        .month = @fromBackingInt(@intCast(month)),
        .day = @intCast(day),
    };
    return @intCast(tzlib.daysFromCivil(date));
}

/// 判断是否为闰年
///
/// 说明：供日期计算与校验路径复用。
pub fn isLeapYear(year: u32) bool {
    return (year % 4 == 0 and year % 100 != 0) or (year % 400 == 0);
}

/// 计算星期几（1-7，1=周一，7=周日）
pub fn getWeekday(year: u32, month: u8, day: u8) u8 {
    const days = daysFromEpoch(year, month, day);
    // 1970-01-01 是周四（4）
    // 所以 (days + 3) % 7 给出 0=周一, 1=周二, ..., 6=周日
    const weekday_raw = @mod(days + 3, 7);
    return @as(u8, @intCast(weekday_raw + 1));
}

/// 将日期转换为整数（便于比较）格式：YYYYMMDD
pub fn dateToInt(year: u32, month: u8, day: u8) u32 {
    return year * 10000 + @as(u32, month) * 100 + day;
}

/// 解析日期字符串 "YYYY-MM-DD" 为整数 YYYYMMDD
pub fn parseDateToInt(date_str: []const u8) !u32 {
    if (date_str.len != 10 or date_str[4] != '-' or date_str[7] != '-') {
        return error.InvalidDateFormat;
    }

    // 解析失败（包含非法字符等）统一视为格式错误，避免把底层 parseInt 的错误细节暴露到上层。
    const year = parseDecimalDigits(u32, date_str[0..4]) catch return error.InvalidDateFormat;
    const month = parseDecimalDigits(u8, date_str[5..7]) catch return error.InvalidDateFormat;
    const day = parseDecimalDigits(u8, date_str[8..10]) catch return error.InvalidDateFormat;

    if (year < 1970 or year > 2100) return error.InvalidDateFormat;
    if (month < 1 or month > 12) return error.InvalidDateFormat;
    if (day < 1 or day > 31) return error.InvalidDateFormat;
    if (day > daysInMonth(year, month)) return error.InvalidDateFormat;

    return dateToInt(year, month, day);
}

/// 解析时间字符串 "HH:MM" 为分钟数（0-1439）
pub fn parseTimeToMinutes(time_str: []const u8) !u16 {
    if (time_str.len != 5 or time_str[2] != ':') {
        return error.InvalidTimeFormat;
    }

    const hour = parseDecimalDigits(u8, time_str[0..2]) catch return error.InvalidTimeFormat;
    const minute = parseDecimalDigits(u8, time_str[3..5]) catch return error.InvalidTimeFormat;

    if (hour > 23 or minute > 59) {
        return error.InvalidTimeFormat;
    }

    return @as(u16, hour) * 60 + minute;
}

fn daysInMonth(year: u32, month: u8) u8 {
    return switch (month) {
        1, 3, 5, 7, 8, 10, 12 => 31,
        4, 6, 9, 11 => 30,
        2 => if (isLeapYear(year)) 29 else 28,
        else => unreachable,
    };
}

// ============================================================================

// tzlib 已拆分到独立文件，降低 timekit.zig 维护复杂度。
const tzlib = @import("timekit_tzlib.zig").tzlib;
