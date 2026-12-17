// src/platform/compat/mod.zig - 跨平台兼容层模块导出入口

pub const atomic = @import("atomic.zig");
pub const time = @import("timekit.zig");
pub const random = @import("random.zig");
pub const fs = @import("fs.zig");
pub const console = @import("console.zig");
pub const socket = @import("socket.zig");
pub const net = @import("net.zig");
pub const events = @import("events.zig");
pub const poll = @import("poll.zig");
pub const wakeup = @import("wakeup.zig");
pub const winsock = @import("winsock.zig");
pub const signal = if (@import("builtin").os.tag == .windows)
    @import("signal_windows.zig")
else
    @import("signal.zig");
pub const dns_resolve = @import("dns_resolve.zig");
pub const process = @import("process.zig");
