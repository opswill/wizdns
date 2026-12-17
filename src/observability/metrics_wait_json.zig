// JSON wait observations shared by listener and upstream runtime snapshots.
const std = @import("std");
const wait_metrics = @import("../runtime/wait_metrics.zig");

pub fn write(snapshot: wait_metrics.Snapshot, writer: anytype) !void {
    try writer.print("{{\"calls\":{d},\"ready_entries\":{d},\"empty_returns\":{d},\"errors\":{d},\"fd_samples\":{d},\"fd_peak\":{d},\"backend_calls\":{{", .{
        snapshot.calls, snapshot.ready_entries, snapshot.empty_returns, snapshot.errors, snapshot.fd_samples, snapshot.fd_peak,
    });
    inline for (std.meta.tags(wait_metrics.Backend), 0..) |backend, i| {
        if (i != 0) try writer.writeAll(",");
        try writer.print("\"{s}\":{d}", .{ @tagName(backend), snapshot.backend_calls[i] });
    }
    inline for (.{ "backend_instances", "fallback_instances", "migrating_instances" }) |field| {
        try writer.print("}},\"{s}\":{{", .{field});
        inline for (std.meta.tags(wait_metrics.Backend), 0..) |backend, i| {
            if (i != 0) try writer.writeAll(",");
            try writer.print("\"{s}\":{d}", .{ @tagName(backend), @field(snapshot, field)[i] });
        }
    }
    try writer.writeAll("},\"fallback_reasons\":{");
    inline for (std.meta.tags(wait_metrics.Fallback), 0..) |reason, i| {
        if (i != 0) try writer.writeAll(",");
        try writer.print("\"{s}\":{d}", .{ @tagName(reason), snapshot.fallback_reasons[i] });
    }
    try writer.print("}},\"watches\":{d},\"ready_objects\":{d},\"retiring_watches\":{d}}}", .{ snapshot.watches, snapshot.ready_objects, snapshot.retiring_watches });
}
