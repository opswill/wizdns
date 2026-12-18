// Windows IOCP socket readiness notifications with acknowledged asynchronous REMOVE.
const std = @import("std");
const api = @import("events.zig");
const socket = @import("socket.zig");
const c = @import("c_windows_events");
// Resolve at initialization so missing OS capability is a normal startup error.
const Notifications = *const fn (
    port: c.HANDLE,
    registration_count: u32,
    registrations: ?[*]c.SOCK_NOTIFY_REGISTRATION,
    timeout_ms: u32,
    completion_count: c.ULONG,
    completions: ?[*]c.OVERLAPPED_ENTRY,
    received: ?*u32,
) callconv(.winapi) c.DWORD;

extern "kernel32" fn GetProcAddress(
    hModule: c.HMODULE,
    lpProcName: [*:0]const u8,
) callconv(.winapi) ?*const anyopaque;

pub const Native = struct {
    pub const kind: api.Kind = .iocp;
    pub const supports_runtime_fallback = true;
    const enabled: u8 = 1;
    const disabled: u8 = 2;
    library: c.HMODULE,
    notifications: Notifications,
    port: c.HANDLE,
    entries: []c.OVERLAPPED_ENTRY,
    wake_pending: std.atomic.Value(bool) = .init(false),
    pub fn init(allocator: std.mem.Allocator, capacity: usize) !Native {
        const library = c.LoadLibraryExW(std.unicode.utf8ToUtf16LeStringLiteral("ws2_32.dll"), null, c.LOAD_LIBRARY_SEARCH_SYSTEM32);
        if (library == null) return error.UnsupportedEventBackend;
        errdefer _ = c.FreeLibrary(library);
        const symbol = GetProcAddress(library, "ProcessSocketNotifications") orelse return error.UnsupportedEventBackend;
        const notifications: Notifications = @ptrCast(@alignCast(symbol));
        const port = c.CreateIoCompletionPort(c.INVALID_HANDLE_VALUE, null, 0, 1);
        if (port == null) return error.EventBackendFailed;
        errdefer _ = c.CloseHandle(port);
        return .{ .library = library, .notifications = notifications, .port = port, .entries = try allocator.alloc(c.OVERLAPPED_ENTRY, @min(capacity, api.MAX_BATCH_EVENTS)) };
    }
    pub fn deinit(self: *Native, allocator: std.mem.Allocator) void {
        _ = c.CloseHandle(self.port);
        _ = c.FreeLibrary(self.library);
        allocator.free(self.entries);
    }
    pub fn update(self: *Native, fd: socket.socket_t, key: usize, interest: api.Interest, state: *usize) !void {
        var filter: u16 = 0;
        if (interest.read) filter |= c.SOCK_NOTIFY_REGISTER_EVENT_IN;
        if (interest.write) filter |= c.SOCK_NOTIFY_REGISTER_EVENT_OUT;
        if (interest.terminal) filter |= c.SOCK_NOTIFY_REGISTER_EVENT_HANGUP;
        if (filter == 0) {
            if (state.* == 0 or state.* == disabled) return;
            try self.change(fd, key, 0, c.SOCK_NOTIFY_OP_DISABLE);
            state.* = disabled;
            return;
        }
        try self.change(fd, key, filter, c.SOCK_NOTIFY_OP_ENABLE);
        state.* = enabled;
    }
    pub fn remove(self: *Native, fd: socket.socket_t, key: usize, state: *usize) !bool {
        if (state.* == 0) return true;
        try self.change(fd, key, 0, c.SOCK_NOTIFY_OP_REMOVE);
        // The registration and completion key remain live until REMOVE is dequeued.
        return false;
    }
    fn change(self: *Native, fd: socket.socket_t, key: usize, filter: u16, operation: u8) !void {
        var registration: c.SOCK_NOTIFY_REGISTRATION = .{
            .socket = fd,
            .completionKey = @ptrFromInt(key),
            .eventFilter = filter,
            .operation = operation,
            .triggerFlags = if (operation == c.SOCK_NOTIFY_OP_ENABLE) c.SOCK_NOTIFY_TRIGGER_PERSISTENT | c.SOCK_NOTIFY_TRIGGER_LEVEL else 0,
            .registrationResult = 0,
        };
        const rc = self.notifications(self.port, 1, @ptrCast(&registration), 0, 0, null, null);
        // A successful batch can still reject this individual registration.
        if (rc != c.ERROR_SUCCESS and rc != c.WAIT_TIMEOUT) {
            return registrationError(rc);
        }
        if (registration.registrationResult != c.ERROR_SUCCESS) {
            return registrationError(registration.registrationResult);
        }
    }
    pub fn wait(self: *Native, output: []api.NativeEvent, timeout_ms: i32) !usize {
        if (output.len == 0) return error.EmptyEventBuffer;
        const capacity = @min(output.len, self.entries.len);
        var received: u32 = 0;
        const rc = self.notifications(self.port, 0, null, if (timeout_ms < 0) c.INFINITE else @intCast(timeout_ms), @intCast(capacity), self.entries.ptr, &received);
        if (rc == c.WAIT_TIMEOUT or rc == c.ERROR_TIMEOUT) return 0;
        if (rc != 0) return error.EventWaitFailed;
        if (received > capacity) return error.InvalidEventCount;
        for (self.entries[0..received], output[0..received]) |event, *out| {
            const flags = event.dwNumberOfBytesTransferred;
            if (event.lpCompletionKey == 0) self.wake_pending.store(false, .seq_cst);
            out.* = .{ .key = event.lpCompletionKey, .detached = flags & c.SOCK_NOTIFY_EVENT_REMOVE != 0, .flags = .{
                .read = flags & c.SOCK_NOTIFY_EVENT_IN != 0,
                .write = flags & c.SOCK_NOTIFY_EVENT_OUT != 0,
                .terminal = flags & c.SOCK_NOTIFY_EVENT_HANGUP != 0,
                .failed = flags & c.SOCK_NOTIFY_EVENT_ERR != 0,
            } };
        }
        return received;
    }
    pub fn wake(self: *Native) !void {
        if (self.wake_pending.swap(true, .seq_cst)) return;
        if (c.PostQueuedCompletionStatus(self.port, 0, 0, null) == 0) {
            self.wake_pending.store(false, .seq_cst);
            return error.EventWakeFailed;
        }
    }
};

fn registrationError(code: c.DWORD) anyerror {
    return switch (code) {
        c.WSAEOPNOTSUPP, c.ERROR_NOT_SUPPORTED => error.UnsupportedSocketProvider,
        c.WSAENOTSOCK => error.InvalidSocket,
        c.WSAEINVAL, c.ERROR_INVALID_PARAMETER => error.InvalidEventRegistration,
        c.WSAENOBUFS, c.ERROR_NOT_ENOUGH_MEMORY => error.SystemResources,
        else => error.EventRegistrationFailed,
    };
}
