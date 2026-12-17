// ingress/metrics_http/response.zig - Metrics HTTP request routing and response formatting

const std = @import("std");
const logger = @import("../../observability/logger.zig");
const metrics_lib = @import("../../observability/metrics.zig");
const metrics_format = @import("../../observability/metrics_format.zig");
const metrics_format_json = @import("../../observability/metrics_format_json.zig");

pub const Route = enum {
    health,
    metrics,
    stats,
    not_found,
};

const BufferWriter = struct {
    allocator: std.mem.Allocator,
    buffer: *std.ArrayList(u8),

    pub fn writeAll(self: *BufferWriter, bytes: []const u8) !void {
        try self.buffer.appendSlice(self.allocator, bytes);
    }

    pub fn print(self: *BufferWriter, comptime fmt: []const u8, args: anytype) !void {
        try self.buffer.print(self.allocator, fmt, args);
    }
};

pub fn parseRequestPath(request: []const u8) ![]const u8 {
    const line_end = std.mem.find(u8, request, "\r\n") orelse return error.InvalidHttpRequest;
    const line = request[0..line_end];
    var parts = std.mem.splitScalar(u8, line, ' ');
    const method = parts.next() orelse return error.InvalidHttpRequest;
    const target = parts.next() orelse return error.InvalidHttpRequest;
    const version = parts.next() orelse return error.InvalidHttpRequest;
    if (parts.next() != null or
        (!std.mem.eql(u8, version, "HTTP/1.0") and !std.mem.eql(u8, version, "HTTP/1.1"))) return error.InvalidHttpRequest;
    if (!std.mem.eql(u8, method, "GET")) return error.MethodNotAllowed;
    const query_idx = std.mem.findScalar(u8, target, '?') orelse target.len;
    return target[0..query_idx];
}

pub fn routeForPath(path: []const u8) Route {
    if (std.mem.eql(u8, path, "/health")) return .health;
    if (std.mem.eql(u8, path, "/metrics")) return .metrics;
    if (std.mem.eql(u8, path, "/stats")) return .stats;
    return .not_found;
}

pub fn prepareResponse(
    allocator: std.mem.Allocator,
    response: *std.ArrayList(u8),
    response_off: *usize,
    collector: *metrics_lib.MetricsCollector,
    request: []const u8,
    scope: []const u8,
) !void {
    response.clearRetainingCapacity();
    response_off.* = 0;
    var writer = BufferWriter{ .allocator = allocator, .buffer = response };

    const path = parseRequestPath(request) catch |err| {
        if (err == error.MethodNotAllowed) {
            try appendPlainResponse(&writer, 405, "Method Not Allowed", "{\"error\":\"method_not_allowed\"}", "application/json", "Allow: GET\r\n");
            return;
        }
        try appendPlainResponse(&writer, 400, "Bad Request", "{\"error\":\"bad_request\"}", "application/json", "");
        return;
    };

    switch (routeForPath(path)) {
        .health => try appendPlainResponse(&writer, 200, "OK", "{\"status\":\"ok\"}", "application/json", ""),
        .not_found => try appendPlainResponse(&writer, 404, "Not Found", "{\"error\":\"not_found\"}", "application/json", ""),
        .metrics => {
            var snapshot = collector.snapshot(allocator) catch |err| {
                logger.err(scope, "生成 metrics snapshot 失败: error={s}", .{@errorName(err)});
                try appendPlainResponse(&writer, 500, "Internal Server Error", "{\"error\":\"snapshot_failed\"}", "application/json", "");
                return;
            };
            defer snapshot.deinit(allocator);
            var body: std.ArrayList(u8) = .empty;
            defer body.deinit(allocator);
            var body_writer = BufferWriter{ .allocator = allocator, .buffer = &body };
            try metrics_format.formatPrometheus(snapshot, &body_writer);
            try appendPlainResponse(&writer, 200, "OK", body.items, "text/plain; version=0.0.4", "");
        },
        .stats => {
            var snapshot = collector.snapshot(allocator) catch |err| {
                logger.err(scope, "生成 metrics snapshot 失败: error={s}", .{@errorName(err)});
                try appendPlainResponse(&writer, 500, "Internal Server Error", "{\"error\":\"snapshot_failed\"}", "application/json", "");
                return;
            };
            defer snapshot.deinit(allocator);
            var body: std.ArrayList(u8) = .empty;
            defer body.deinit(allocator);
            var body_writer = BufferWriter{ .allocator = allocator, .buffer = &body };
            try metrics_format_json.formatJson(snapshot, &body_writer);
            try appendPlainResponse(&writer, 200, "OK", body.items, "application/json", "");
        },
    }
}

pub fn prepareHeaderTooLarge(
    allocator: std.mem.Allocator,
    response: *std.ArrayList(u8),
    response_off: *usize,
) !void {
    response.clearRetainingCapacity();
    response_off.* = 0;
    var writer = BufferWriter{ .allocator = allocator, .buffer = response };
    try appendPlainResponse(&writer, 431, "Request Header Fields Too Large", "{\"error\":\"request_header_too_large\"}", "application/json", "");
}

fn appendPlainResponse(writer: *BufferWriter, status: u16, reason: []const u8, body: []const u8, content_type: []const u8, extra_headers: []const u8) !void {
    try writer.print("HTTP/1.1 {d} {s}\r\n", .{ status, reason });
    try writer.print("Content-Type: {s}\r\n", .{content_type});
    try writer.print("Content-Length: {d}\r\n", .{body.len});
    try writer.writeAll(extra_headers);
    try writer.writeAll("Connection: close\r\n\r\n");
    try writer.writeAll(body);
}
