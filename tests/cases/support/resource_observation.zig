// Observes asynchronous resource publication without retrying failed DNS transports.
const std = @import("std");
const compat = @import("wizdns").platform.compat;
const fixtures = @import("../../support/scenario_fixtures.zig");
const tmpdir = @import("../../support/core/tmpdir.zig");

pub fn replaceLocalFile(tmp: *tmpdir.Tmp, path: []const u8, content: []const u8) !void {
    const previous_mtime = blk: {
        const file = try tmp.dir().openFile(std.testing.io, path, .{});
        defer file.close(std.testing.io);
        break :blk (try file.stat(std.testing.io)).mtime.toNanoseconds();
    };
    try tmpdir.writeFile(tmp.dir(), path, content);
    const file = try tmp.dir().openFile(std.testing.io, path, .{ .mode = .read_write });
    defer file.close(std.testing.io);
    try file.setTimestamps(std.testing.io, .{
        .modify_timestamp = .{ .new = std.Io.Timestamp.fromNanoseconds(@intCast(previous_mtime + std.time.ns_per_s)) },
    });
}

pub fn waitForRcode(port: u16, qname: []const u8, expected_rcode: u16, timeout_ms: u32) !void {
    const allocator = std.testing.allocator;
    const request = try fixtures.buildDnsQuery(allocator, 0xD102, qname, 1);
    defer allocator.free(request);
    const validation = fixtures.dns.response_validation;
    const expectation = try validation.queryExpectation(request);
    const deadline = compat.net.makeDeadlineNs(timeout_ms);
    while (true) {
        const remaining = try compat.net.remainingMs(deadline);
        const packet = try fixtures.queryDnsOverUdpRaw(port, request, @intCast(@min(remaining, 1500)), allocator);
        defer allocator.free(packet);
        const rcode = try validation.validateResponseMatchesExpectation(packet, expectation);
        if (rcode == expected_rcode) return;
        if (rcode != 0) return error.UnexpectedDnsRcode;
        try std.Io.sleep(std.testing.io, .fromMilliseconds(@min(try compat.net.remainingMs(deadline), 100)), .awake);
    }
}

pub fn waitForAnswerIp(port: u16, qname: []const u8, expected_ip: []const u8, timeout_ms: u32) !void {
    const allocator = std.testing.allocator;
    const request = try fixtures.buildDnsQuery(allocator, 0xD101, qname, 1);
    defer allocator.free(request);
    const validation = fixtures.dns.response_validation;
    const expectation = try validation.queryExpectation(request);
    const deadline = compat.net.makeDeadlineNs(timeout_ms);
    while (true) {
        const remaining = try compat.net.remainingMs(deadline);
        const packet = try fixtures.queryDnsOverUdpRaw(port, request, @intCast(@min(remaining, 1500)), allocator);
        defer allocator.free(packet);
        const rcode = try validation.validateResponseMatchesExpectation(packet, expectation);
        // Before the first publication the configured fallback upstream can return SERVFAIL.
        if (rcode != 0 and rcode != 2) return error.UnexpectedDnsRcode;
        const header = try fixtures.dns.parseHeader(packet);
        if (rcode == 0 and header.ancount != 0) {
            const ip = try fixtures.extractSingleAnswerIp(packet, allocator);
            defer allocator.free(ip);
            if (std.mem.eql(u8, ip, expected_ip)) return;
        }
        const pause_ms = @min(try compat.net.remainingMs(deadline), 100);
        try std.Io.sleep(std.testing.io, .fromMilliseconds(pause_ms), .awake);
    }
}
