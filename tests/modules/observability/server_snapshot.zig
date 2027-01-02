// Server metadata for formatter fixtures using the selected target and build version.
const builtin = @import("builtin");
const wizdns = @import("wizdns");

pub fn make(uptime_seconds: u64) @FieldType(wizdns.observability.metrics.MetricsSnapshot, "server") {
    return .{
        .version = wizdns.internals.build_version,
        .os = @tagName(builtin.os.tag),
        .arch = @tagName(builtin.cpu.arch),
        .zig_version_major = builtin.zig_version.major,
        .zig_version_minor = builtin.zig_version.minor,
        .zig_version_patch = builtin.zig_version.patch,
        .uptime_seconds = uptime_seconds,
    };
}
