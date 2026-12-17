// Native notification callback fixtures and capability detection.
const std = @import("std");
const builtin = @import("builtin");
const compat = @import("wizdns").platform.compat;
const skip = @import("../core/skip.zig");

pub fn requireSupported() !void {
    if (!Fixture.supported) {
        return skip.withReason("socket notification contract tests require the Windows notification backend");
    }
}

pub const Fixture = if (builtin.os.tag == .windows) struct {
    pub const supported = true;
    pub const errors = struct {
        pub const invalid_parameter: u32 = 87;
        pub const unsupported_provider: u32 = 10045;
        pub const wait_timeout: u32 = 258;
    };
    pub const registration_failures = .{
        .{ @as(u32, 10045), error.UnsupportedSocketProvider }, // WSAEOPNOTSUPP
        .{ @as(u32, 50), error.UnsupportedSocketProvider }, // ERROR_NOT_SUPPORTED
        .{ @as(u32, 10038), error.InvalidSocket }, // WSAENOTSOCK
        .{ @as(u32, 10022), error.InvalidEventRegistration }, // WSAEINVAL
        .{ @as(u32, 87), error.InvalidEventRegistration }, // ERROR_INVALID_PARAMETER
        .{ @as(u32, 10055), error.SystemResources }, // WSAENOBUFS
        .{ @as(u32, 8), error.SystemResources }, // ERROR_NOT_ENOUGH_MEMORY
        .{ @as(u32, 5), error.EventRegistrationFailed }, // ERROR_ACCESS_DENIED
    };
    pub const Operation = enum(u8) { enable = 1, disable = 2, remove = 4, _ };
    pub const read_filter: u16 = 1;
    const Native = @FieldType(@FieldType(@FieldType(compat.events.Backend, "native"), "implementation"), "preferred");
    const Params = @typeInfo(@typeInfo(@FieldType(Native, "notifications")).pointer.child).@"fn".param_types;
    pub var batch_error: u32 = 0;
    pub var registration_error: u32 = 0;
    pub var reported_count: u32 = 0;
    pub var requested_count: u32 = 0;
    pub var operations: usize = 0;
    pub var last_operation: Operation = @fromBackingInt(@intCast(0));
    pub var last_filter: u16 = 0;
    pub var last_trigger: u8 = 0;

    fn notify(_: Params[0].?, _: Params[1].?, registrations: Params[2].?, _: Params[3].?, count: Params[4].?, _: Params[5].?, received: Params[6].?) callconv(.winapi) u32 {
        if (registrations) |items| {
            operations += 1;
            last_operation = @fromBackingInt(@intCast(items[0].operation));
            last_filter = items[0].eventFilter;
            last_trigger = items[0].triggerFlags;
            items[0].registrationResult = registration_error;
        }
        if (received) |value| value.* = reported_count;
        requested_count = count;
        return batch_error;
    }
    pub fn mock() !Native {
        // Callback contract tests own only storage; no OS API or handle is used.
        return .{
            .library = null,
            .port = null,
            .notifications = notify,
            .entries = try std.testing.allocator.alloc(std.meta.Elem(@FieldType(Native, "entries")), 1),
        };
    }
    pub fn init() !Native {
        return Native.init(std.testing.allocator, 1) catch |err| {
            if (err == error.UnsupportedEventBackend) {
                return skip.withReason("Windows ProcessSocketNotifications is unavailable; live IOCP socket readiness requires this OS capability");
            }
            return err;
        };
    }
    pub fn reset() void {
        batch_error = 0;
        registration_error = 0;
        reported_count = 0;
        requested_count = 0;
        operations = 0;
        last_operation = @fromBackingInt(@intCast(0));
        last_filter = 0;
        last_trigger = 0;
    }
} else struct {
    pub const supported = false;
};
