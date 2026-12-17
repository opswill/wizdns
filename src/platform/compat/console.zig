// src/platform/compat/console.zig - 跨平台控制台输出封装

const std = @import("std");
const builtin = @import("builtin");

/// 控制台输出兼容层（用于 Windows 解决 UTF-8 中文乱码）。
///
/// 说明：
/// - platform 之外的模块禁止直接使用 std.posix/Win32，这里集中封装。
/// - Windows 下如果目标是控制台句柄，使用 WriteConsoleW 以 UTF-16 输出。
/// - 若输出被重定向（pipe/file），WriteConsoleW 会失败，此时回退为字节写入。
const windows_console = if (builtin.os.tag == .windows)
    struct {
        const HANDLE = *anyopaque;
        const DWORD = u32;
        const BOOL = i32;

        pub const STD_ERROR_HANDLE: i32 = -12;

        extern "kernel32" fn GetStdHandle(nStdHandle: i32) callconv(.winapi) ?HANDLE;
        extern "kernel32" fn WriteConsoleW(
            hConsoleOutput: HANDLE,
            lpBuffer: [*]const u16,
            nNumberOfCharsToWrite: DWORD,
            lpNumberOfCharsWritten: ?*DWORD,
            lpReserved: ?*anyopaque,
        ) callconv(.winapi) BOOL;
    }
else
    struct {};

pub fn print(comptime fmt: []const u8, args: anytype) void {
    var stack_buf: [1024]u8 = undefined;
    if (std.mem.print(&stack_buf, fmt, args)) |msg| {
        writeAll(msg);
        return;
    } else |_| {}

    const msg = std.heap.page_allocator.print(fmt, args) catch {
        writeAll("[console] format output failed\n");
        return;
    };
    defer std.heap.page_allocator.free(msg);
    writeAll(msg);
}

pub fn writeAll(msg: []const u8) void {
    if (builtin.os.tag != .windows) {
        std.debug.print("{s}", .{msg});
        return;
    }

    const h = windows_console.GetStdHandle(windows_console.STD_ERROR_HANDLE) orelse {
        std.debug.print("{s}", .{msg});
        return;
    };
    if (h == std.os.windows.INVALID_HANDLE_VALUE) {
        std.debug.print("{s}", .{msg});
        return;
    }

    var remaining = msg;
    while (remaining.len != 0) {
        const take = utf8ChunkLen(remaining, 4096);
        const chunk = remaining[0..take];

        var wbuf: [4096]u16 = undefined;
        const wlen = std.unicode.utf8ToUtf16Le(&wbuf, chunk) catch {
            std.debug.print("{s}", .{remaining});
            return;
        };

        var offset: usize = 0;
        while (offset < wlen) {
            var written: windows_console.DWORD = 0;
            const ok = windows_console.WriteConsoleW(h, wbuf[offset..wlen].ptr, @intCast(wlen - offset), &written, null);
            if (ok == 0 or written == 0) {
                std.debug.print("{s}", .{remaining});
                return;
            }
            offset += written;
        }
        remaining = remaining[take..];
    }
}

fn utf8ChunkLen(msg: []const u8, max_len: usize) usize {
    if (msg.len <= max_len) return msg.len;
    var end = max_len;
    while (end > 0 and (msg[end] & 0xC0) == 0x80) : (end -= 1) {}
    return if (end == 0) max_len else end;
}
