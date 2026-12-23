// src/observability/metrics_json_writer.zig - JSON metrics value writer

const std = @import("std");

pub fn writeBucketCounts(writer: anytype, comptime Bucket: type, counts: []const u64) !void {
    for (counts, 0..) |count, idx| {
        if (idx != 0) try writer.writeAll(",");
        const bucket: Bucket = @fromBackingInt(@intCast(idx));
        try writeJsonString(writer, bucket.asString());
        try writer.print(":{d}", .{count});
    }
}

pub fn writeJsonString(writer: anytype, value: []const u8) !void {
    try writer.writeAll("\"");
    var clean_start: usize = 0;
    var i: usize = 0;
    while (i < value.len) {
        const ch = value[i];
        if (ch < 0x80) {
            const escaped: ?[]const u8 = switch (ch) {
                '\\' => "\\\\",
                '"' => "\\\"",
                0x08 => "\\b",
                0x0C => "\\f",
                '\n' => "\\n",
                '\r' => "\\r",
                '\t' => "\\t",
                else => null,
            };
            if (escaped) |rep| {
                if (i > clean_start) try writer.writeAll(value[clean_start..i]);
                try writer.writeAll(rep);
                clean_start = i + 1;
            } else if (ch < 0x20) {
                if (i > clean_start) try writer.writeAll(value[clean_start..i]);
                try writer.print("\\u{X:0>4}", .{@as(u16, ch)});
                clean_start = i + 1;
            }
            i += 1;
            continue;
        }

        // Preserve valid UTF-8 codepoints verbatim; escape invalid bytes so output remains valid RFC 8259 JSON.
        const seq_len = std.unicode.utf8ByteSequenceLength(ch) catch 0;
        if (seq_len >= 2 and i + seq_len <= value.len and std.unicode.utf8ValidateSlice(value[i .. i + seq_len])) {
            i += seq_len;
            continue;
        }
        if (i > clean_start) try writer.writeAll(value[clean_start..i]);
        try writer.print("\\u{X:0>4}", .{@as(u16, ch)});
        i += 1;
        clean_start = i;
    }
    if (clean_start < value.len) try writer.writeAll(value[clean_start..]);
    try writer.writeAll("\"");
}

pub fn bytesToMiB(bytes: u64) f64 {
    return @as(f64, @floatFromInt(bytes)) / (1024.0 * 1024.0);
}

pub fn formatUptimeCompact(buf: []u8, total_seconds: u64) ![]const u8 {
    const days = total_seconds / (24 * 60 * 60);
    const rem_after_days = total_seconds % (24 * 60 * 60);
    const hours = rem_after_days / (60 * 60);
    const rem_after_hours = rem_after_days % (60 * 60);
    const minutes = rem_after_hours / 60;
    const seconds = rem_after_hours % 60;

    if (days != 0) return std.mem.print(buf, "{d}d {d}h {d}m", .{ days, hours, minutes });
    if (hours != 0) return std.mem.print(buf, "{d}h {d}m {d}s", .{ hours, minutes, seconds });
    if (minutes != 0) return std.mem.print(buf, "{d}m {d}s", .{ minutes, seconds });
    return std.mem.print(buf, "{d}s", .{seconds});
}

pub fn formatPercentCompact(buf: []u8, ratio: f64) ![]const u8 {
    return std.mem.print(buf, "{d:.1}%", .{ratio * 100.0});
}
