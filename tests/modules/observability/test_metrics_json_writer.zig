// Observability metrics json writer tests.

const std = @import("std");
const ti = @import("wizdns").internals;

const json_writer = ti.observability.metrics_json_writer;

const BufferWriter = struct {
    list: std.ArrayList(u8) = .empty,

    pub fn deinit(self: *BufferWriter) void {
        self.list.deinit(std.testing.allocator);
    }

    pub fn writeAll(self: *BufferWriter, bytes: []const u8) !void {
        try self.list.appendSlice(std.testing.allocator, bytes);
    }

    pub fn print(self: *BufferWriter, comptime fmt: []const u8, args: anytype) !void {
        var buf: [64]u8 = undefined;
        try self.writeAll(try std.mem.print(&buf, fmt, args));
    }
};

test "observability.metrics_json_writer: strings are JSON escaped" {
    var writer = BufferWriter{};
    defer writer.deinit();

    try json_writer.writeJsonString(&writer, "a\"b\\c\n\r\t" ++ [_]u8{1});
    try std.testing.expectEqualStrings("\"a\\\"b\\\\c\\n\\r\\t\\u0001\"", writer.list.items);
}

test "observability.metrics_json_writer: compact numeric helpers keep stable units" {
    try std.testing.expectEqual(@as(f64, 1.5), json_writer.bytesToMiB(1024 * 1024 + 512 * 1024));

    var buf: [32]u8 = undefined;
    try std.testing.expectEqualStrings("59s", try json_writer.formatUptimeCompact(&buf, 59));
    try std.testing.expectEqualStrings("1m 1s", try json_writer.formatUptimeCompact(&buf, 61));
    try std.testing.expectEqualStrings("2h 3m 4s", try json_writer.formatUptimeCompact(&buf, 7384));
    try std.testing.expectEqualStrings("1d 2h 3m", try json_writer.formatUptimeCompact(&buf, 93780));
    try std.testing.expectEqualStrings("12.3%", try json_writer.formatPercentCompact(&buf, 0.1234));
}
