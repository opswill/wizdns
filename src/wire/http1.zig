// wire/http1.zig - HTTP/1 header and chunked-body wire helpers

const std = @import("std");

pub const MAX_HEADER_BYTES = 64 * 1024;

pub const HeaderLine = struct {
    name: []const u8,
    value: []const u8,
};

pub const ResponseHead = struct {
    status_code: u16,
    headers: []const u8,
};

fn isHeaderNameByte(byte: u8) bool {
    return std.ascii.isAlphanumeric(byte) or std.mem.findScalar(u8, "!#$%&'*+-.^_`|~", byte) != null;
}

pub fn parseHeaderLine(line: []const u8) !HeaderLine {
    const colon = std.mem.findScalar(u8, line, ':') orelse return error.InvalidHeader;
    if (colon == 0) return error.InvalidHeader;
    for (line[0..colon]) |byte| {
        if (!isHeaderNameByte(byte)) return error.InvalidHeader;
    }
    for (line[colon + 1 ..]) |byte| {
        if (byte != '\t' and (byte < 0x20 or byte == 0x7f)) return error.InvalidHeader;
    }
    return .{
        .name = line[0..colon],
        .value = std.mem.trim(u8, line[colon + 1 ..], " \t"),
    };
}

fn validateHeaderBlock(headers: []const u8) !void {
    if (headers.len == 0) return;
    var it = std.mem.splitSequence(u8, headers, "\r\n");
    while (it.next()) |line| {
        if (line.len == 0) return error.InvalidHeader;
        _ = try parseHeaderLine(line);
    }
}

pub fn parseResponseHead(header_blob: []const u8) !ResponseHead {
    const line_end = std.mem.find(u8, header_blob, "\r\n") orelse header_blob.len;
    const status_code = parseStatusCode(header_blob[0..line_end]) orelse return error.InvalidResponse;
    const headers = if (line_end == header_blob.len) "" else header_blob[line_end + 2 ..];
    validateHeaderBlock(headers) catch return error.InvalidResponse;
    return .{ .status_code = status_code, .headers = headers };
}

pub fn findHeaderBlockEnd(data: []const u8) !?usize {
    const delimiter_start = std.mem.find(u8, data, "\r\n\r\n") orelse {
        if (data.len > MAX_HEADER_BYTES) return error.ResponseHeadersTooLarge;
        return null;
    };
    const block_end = delimiter_start + 4;
    if (block_end > MAX_HEADER_BYTES) return error.ResponseHeadersTooLarge;
    return block_end;
}

pub fn parseStatusCode(status_line: []const u8) ?u16 {
    if (status_line.len < 12) return null;
    if (!std.mem.eql(u8, status_line[0..8], "HTTP/1.0") and !std.mem.eql(u8, status_line[0..8], "HTTP/1.1")) return null;
    if (status_line[8] != ' ' or (status_line.len > 12 and status_line[12] != ' ')) return null;
    const code = status_line[9..12];
    for (code) |byte| if (!std.ascii.isDigit(byte)) return null;
    if (status_line.len > 13) {
        for (status_line[13..]) |byte| {
            if (byte != '\t' and (byte < 0x20 or byte == 0x7f)) return null;
        }
    }
    return std.fmt.parseInt(u16, code, 10) catch null;
}

pub fn hasHeaderToken(headers: []const u8, name: []const u8, token: []const u8) bool {
    var line_it = std.mem.splitSequence(u8, headers, "\r\n");
    while (line_it.next()) |line| {
        const colon = std.mem.findScalar(u8, line, ':') orelse continue;
        const key = line[0..colon];
        if (!std.ascii.eqlIgnoreCase(key, name)) continue;

        var token_it = std.mem.splitScalar(u8, line[colon + 1 ..], ',');
        while (token_it.next()) |raw| {
            if (std.ascii.eqlIgnoreCase(std.mem.trim(u8, raw, " \t"), token)) return true;
        }
    }
    return false;
}

pub fn findHeaderValue(headers: []const u8, name: []const u8) ?[]const u8 {
    var it = std.mem.splitSequence(u8, headers, "\r\n");
    while (it.next()) |line| {
        const colon = std.mem.findScalar(u8, line, ':') orelse continue;
        const key = line[0..colon];
        if (!std.ascii.eqlIgnoreCase(key, name)) continue;
        return std.mem.trim(u8, line[colon + 1 ..], " \t");
    }
    return null;
}

pub fn parseContentLength(headers: []const u8) !?usize {
    var content_length: ?usize = null;
    var line_it = std.mem.splitSequence(u8, headers, "\r\n");
    while (line_it.next()) |line| {
        const colon = std.mem.findScalar(u8, line, ':') orelse continue;
        const key = line[0..colon];
        if (!std.ascii.eqlIgnoreCase(key, "content-length")) continue;

        var value_it = std.mem.splitScalar(u8, line[colon + 1 ..], ',');
        while (value_it.next()) |raw| {
            const value = std.mem.trim(u8, raw, " \t");
            if (value.len == 0) return error.InvalidContentLength;
            for (value) |byte| if (!std.ascii.isDigit(byte)) return error.InvalidContentLength;
            const parsed = std.fmt.parseInt(usize, value, 10) catch return error.InvalidContentLength;
            if (content_length) |expected| {
                if (parsed != expected) return error.InvalidContentLength;
            } else {
                content_length = parsed;
            }
        }
    }
    return content_length;
}

pub fn usesChunkedTransferEncoding(headers: []const u8) !bool {
    var chunked = false;
    var line_it = std.mem.splitSequence(u8, headers, "\r\n");
    while (line_it.next()) |line| {
        const colon = std.mem.findScalar(u8, line, ':') orelse continue;
        const key = line[0..colon];
        if (!std.ascii.eqlIgnoreCase(key, "transfer-encoding")) continue;

        var value_it = std.mem.splitScalar(u8, line[colon + 1 ..], ',');
        while (value_it.next()) |raw| {
            const value = std.mem.trim(u8, raw, " \t");
            if (chunked or !std.ascii.eqlIgnoreCase(value, "chunked")) return error.InvalidResponse;
            chunked = true;
        }
    }
    return chunked;
}

fn parseChunkSize(line: []const u8) !usize {
    if (line.len > MAX_HEADER_BYTES) return error.InvalidChunkedBody;
    const size = if (std.mem.findScalar(u8, line, ';')) |semicolon| blk: {
        for (line[semicolon + 1 ..]) |byte| {
            if (byte != '\t' and (byte < 0x20 or byte == 0x7f)) return error.InvalidChunkedBody;
        }
        break :blk std.mem.trimEnd(u8, line[0..semicolon], " \t");
    } else line;
    if (size.len == 0) return error.InvalidChunkedBody;
    for (size) |byte| if (!std.ascii.isHex(byte)) return error.InvalidChunkedBody;
    return std.fmt.parseInt(usize, size, 16) catch error.InvalidChunkedBody;
}

pub const ChunkedMessageScanner = struct {
    pos: usize = 0,
    chunk_size: usize = 0,
    decoded_bytes: usize = 0,
    trailers_start: usize = 0,
    phase: enum { size, data, trailers } = .size,

    pub fn advance(self: *@This(), body: []const u8) !?usize {
        if (self.pos > body.len) return error.InvalidChunkedBody;
        while (true) switch (self.phase) {
            .size => {
                const line_end = std.mem.findPos(u8, body, self.pos, "\r\n") orelse {
                    const pending = body[self.pos..];
                    const delimiter_prefix: usize = @intFromBool(pending.len != 0 and pending[pending.len - 1] == '\r');
                    if (pending.len - delimiter_prefix > MAX_HEADER_BYTES) return error.InvalidChunkedBody;
                    return null;
                };
                self.chunk_size = try parseChunkSize(body[self.pos..line_end]);
                self.decoded_bytes = std.math.add(usize, self.decoded_bytes, self.chunk_size) catch return error.InvalidChunkedBody;
                self.pos = line_end + 2;
                if (self.chunk_size == 0) {
                    self.trailers_start = self.pos;
                    self.phase = .trailers;
                } else {
                    self.phase = .data;
                }
            },
            .data => {
                if (self.chunk_size > body.len - self.pos) return null;
                const chunk_end = self.pos + self.chunk_size;
                if (body.len - chunk_end < 2) return null;
                if (!std.mem.eql(u8, body[chunk_end .. chunk_end + 2], "\r\n")) return error.InvalidChunkedBody;
                self.pos = chunk_end + 2;
                self.phase = .size;
            },
            .trailers => {
                const line_end = std.mem.findPos(u8, body, self.pos, "\r\n") orelse {
                    if (body.len - self.trailers_start > MAX_HEADER_BYTES) return error.InvalidChunkedBody;
                    return null;
                };
                if (line_end + 2 - self.trailers_start > MAX_HEADER_BYTES) return error.InvalidChunkedBody;
                if (line_end == self.pos) return line_end + 2;
                _ = parseHeaderLine(body[self.pos..line_end]) catch return error.InvalidChunkedBody;
                self.pos = line_end + 2;
            },
        };
    }
};

pub fn findChunkedMessageEnd(body: []const u8) !?usize {
    var scanner = ChunkedMessageScanner{};
    return scanner.advance(body);
}

pub fn decodeChunkedBody(allocator: std.mem.Allocator, body: []const u8) ![]u8 {
    const owned = try allocator.dupe(u8, body);
    errdefer allocator.free(owned);
    const decoded = try decodeChunkedBodyInPlace(owned);
    return try allocator.realloc(owned, decoded.len);
}

/// Decodes chunk framing in place and returns the borrowed decoded prefix.
pub fn decodeChunkedBodyInPlace(body: []u8) ![]u8 {
    var write_pos: usize = 0;

    var pos: usize = 0;
    while (true) {
        const line_end = std.mem.findPos(u8, body, pos, "\r\n") orelse return error.InvalidChunkedBody;
        const chunk_size = try parseChunkSize(body[pos..line_end]);
        pos = line_end + 2;

        if (chunk_size == 0) {
            const trailers_start = pos;
            while (true) {
                const trailer_end = std.mem.findPos(u8, body, pos, "\r\n") orelse return error.InvalidChunkedBody;
                if (trailer_end + 2 - trailers_start > MAX_HEADER_BYTES) return error.InvalidChunkedBody;
                if (trailer_end == pos) {
                    return body[0..write_pos];
                }
                _ = parseHeaderLine(body[pos..trailer_end]) catch return error.InvalidChunkedBody;
                pos = trailer_end + 2;
            }
        }
        if (chunk_size > body.len - pos) return error.InvalidChunkedBody;
        const chunk_end = pos + chunk_size;
        if (body.len - chunk_end < 2) return error.InvalidChunkedBody;
        if (!std.mem.eql(u8, body[chunk_end .. chunk_end + 2], "\r\n")) return error.InvalidChunkedBody;
        @memmove(body[write_pos .. write_pos + chunk_size], body[pos..chunk_end]);
        write_pos += chunk_size;
        pos = chunk_end + 2;
    }
}
