// Buffered DNS stream reads preserve fragmented frames, coalesced frames and allocation failures.
const std = @import("std");
const framed = @import("wizdns").internals.outbound.dns_client.framed_dns;

const Source = struct {
    bytes: []const u8,
    offset: usize = 0,
    calls: usize = 0,
    chunk: usize = 16384,
    pause: bool = false,

    fn read(self: *@This(), buffer: []u8) !usize {
        if (self.pause) return error.WouldBlock;
        self.calls += 1;
        const count = @min(@min(buffer.len, self.chunk), self.bytes.len - self.offset);
        @memcpy(buffer[0..count], self.bytes[self.offset..][0..count]);
        self.offset += count;
        self.pause = self.chunk == 1;
        return count;
    }
};

fn request() framed.RequestContext {
    return .{ .token = 1, .framed_query = &.{}, .original_id = 0, .upstream_id = 0, .deadline_ns = 1 };
}

test "stream response reader: fragmented and coalesced frames retain exact boundaries" {
    const wire = "\x00\x03abc\x00\x04defg";
    for ([_]usize{ 1, 3, 16384 }) |chunk| {
        var reader: framed.ResponseReader = .{};
        var source = Source{ .bytes = wire, .chunk = chunk };
        for ([_][]const u8{ "abc", "defg" }) |expected| {
            var active = request();
            defer if (active.response) |body| std.testing.allocator.free(body);
            while (true) {
                reader.readResponse(std.testing.allocator, &active, &source, Source.read) catch |err| {
                    if (err != error.WouldBlock) return err;
                    source.pause = false;
                    continue;
                };
                break;
            }
            try std.testing.expectEqualSlices(u8, expected, active.response.?);
        }
        try std.testing.expect(!reader.hasBuffered());
        if (chunk == 16384) try std.testing.expectEqual(@as(usize, 1), source.calls);
    }
}

test "stream response reader: OOM retains unread payload and zero frames are rejected" {
    var reader: framed.ResponseReader = .{};
    var source = Source{ .bytes = "\x00\x03abc" };
    var active = request();
    defer if (active.response) |body| std.testing.allocator.free(body);
    var failing = std.testing.FailingAllocator.init(std.testing.allocator, .{ .fail_index = 0 });
    try std.testing.expectError(error.OutOfMemory, reader.readResponse(failing.allocator(), &active, &source, Source.read));
    try std.testing.expectEqual(@as(usize, 2), active.response_len_read);
    try std.testing.expect(active.response == null);
    try reader.readResponse(std.testing.allocator, &active, &source, Source.read);
    try std.testing.expectEqualSlices(u8, "abc", active.response.?);
    try std.testing.expectEqual(@as(usize, 1), source.calls);

    reader.reset();
    source = .{ .bytes = "\x00\x00" };
    var invalid = request();
    try std.testing.expectError(error.InvalidResponseLength, reader.readResponse(std.testing.allocator, &invalid, &source, Source.read));
}

test "stream response reader: maximum frame spans bounded buffer and EOF keeps partial body" {
    const wire = try std.testing.allocator.alloc(u8, 65537);
    defer std.testing.allocator.free(wire);
    @memset(wire, 0x5a);
    wire[0] = 0xff;
    wire[1] = 0xff;
    var reader: framed.ResponseReader = .{};
    var source = Source{ .bytes = wire };
    var active = request();
    defer if (active.response) |body| std.testing.allocator.free(body);
    try reader.readResponse(std.testing.allocator, &active, &source, Source.read);
    try std.testing.expectEqualSlices(u8, wire[2..], active.response.?);
    reader.reset();
    var partial = request();
    defer if (partial.response) |body| std.testing.allocator.free(body);
    source = .{ .bytes = "\x00\x03ab" };
    try std.testing.expectError(error.ConnectionClosed, reader.readResponse(std.testing.allocator, &partial, &source, Source.read));
    try std.testing.expectEqual(@as(usize, 2), partial.response_off);
}
