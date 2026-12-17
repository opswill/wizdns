// Exercises graceful shutdown with pending protocol work and real capability failures.
const std = @import("std");
const process_trace = @import("../../support/platform/process_trace.zig");
const compat = @import("wizdns").platform.compat;
const process = @import("../../support/core/process_runner.zig");
const tmpdir = @import("../../support/core/tmpdir.zig");
const client = @import("../support/dns_client_runtime.zig");
const socket = compat.socket;
const port_reservation = @import("../../support/core/port_reservation.zig");
const packet = "\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x07pending\x08shutdown\x04test\x00\x00\x01\x00\x01";
fn configuration(a: std.mem.Allocator, template: []const u8, ports: [4]u16) ![]const u8 {
    var value = template;
    for ([_][]const u8{ "@listen_port@", "@upstream_port@", "@metrics_port@", "@doh_port@" }, ports) |key, port| value = try std.mem.replaceOwned(u8, a, value, key, try a.print("{d}", .{port}));
    return value;
}
fn connect(port: u16) !socket.socket_t {
    const fd = try socket.socket(socket.AF.INET, socket.SOCK.STREAM, socket.IPPROTO.TCP);
    errdefer socket.close(fd);
    try socket.setRecvTimeoutMs(fd, 2000);
    try socket.setSendTimeoutMs(fd, 2000);
    const address = compat.dns_resolve.initIp4(.{ 127, 0, 0, 1 }, port);
    try socket.connect(fd, address.sockaddrConst(), address.getOsSockLen());
    return fd;
}
fn waitForUpstreamLog(tmp: *tmpdir.Tmp, needle: []const u8, expected: usize) !void {
    const deadline = compat.time.monotonicNs() + 8 * std.time.ns_per_s;
    while (compat.time.monotonicNs() < deadline) {
        const text = try tmp.dir().readFileAlloc(std.testing.io, "wizdns-upstream.json.stderr.log", std.testing.allocator, .limited(1024 * 1024));
        defer std.testing.allocator.free(text);
        if (std.mem.count(u8, text, needle) >= expected) return;
        compat.time.sleepNs(10 * std.time.ns_per_ms);
    }
    return error.PendingQueriesNotEstablished;
}
fn shutdown(fault: ?process_trace.Fault) !void {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    var tmp = tmpdir.Tmp.init();
    defer tmp.deinit();
    var reservations = try port_reservation.reserve(4);
    defer for (&reservations) |*reservation| reservation.deinit();
    var ports: [4]u16 = undefined;
    for (&ports, &reservations) |*port, *reservation| port.* = reservation.port;
    try tmpdir.writeFile(tmp.dir(), "server.crt", @embedFile("../../fixtures/tls/server.crt"));
    try tmpdir.writeFile(tmp.dir(), "server.key", @embedFile("../../fixtures/tls/server.key"));
    const upstream_cfg = try configuration(a, @embedFile("../data/signal_shutdown/upstream.json"), ports);
    reservations[1].releaseUdp();
    var upstream = try process.spawnWithConfig(&tmp, "upstream.json", upstream_cfg);
    defer process.cleanupChild(&upstream);
    try process.waitForStartup(&tmp, "wizdns-upstream.json.stderr.log");
    const cfg = try configuration(a, @embedFile("../data/signal_shutdown/config.json"), ports);
    for (&reservations) |*reservation| reservation.deinit();
    var child = if (fault) |f| try process.spawnWithConfigFault(&tmp, "config.json", cfg, f) else try process.spawnWithConfig(&tmp, "config.json", cfg);
    defer process.cleanupChild(&child);
    try process.waitForStartup(&tmp, "wizdns-config.json.stderr.log");
    const connection_ports = [_]u16{ ports[2], ports[1], ports[3], ports[0], ports[0], ports[0], ports[0] };
    var sockets: [connection_ports.len]socket.socket_t = undefined;
    var connected: usize = 0;
    defer for (sockets[0..connected]) |fd| socket.close(fd);
    for (connection_ports) |port| {
        sockets[connected] = try connect(port);
        connected += 1;
    }
    try client.sendAll(sockets[0], "GET /health HTTP/1.1\r\n", compat.net.makeDeadlineNs(2000));
    const health = try connect(ports[2]);
    defer socket.close(health);
    try client.sendAll(health, "GET /health HTTP/1.1\r\nHost: localhost\r\n\r\n", compat.net.makeDeadlineNs(2000));
    var response: [16]u8 = undefined;
    try client.recvExact(health, &response, compat.net.makeDeadlineNs(2000));
    try std.testing.expect(std.mem.indexOf(u8, &response, "200 OK") != null);
    try client.sendAll(sockets[2], "\x16\x03\x03\x00", compat.net.makeDeadlineNs(2000));
    try client.sendAll(sockets[3], "\x00", compat.net.makeDeadlineNs(2000));
    try client.sendAll(sockets[4], "\x00\x27\x12\x34\x01\x00", compat.net.makeDeadlineNs(2000));
    for (0..8) |_| {
        try client.sendAll(sockets[5], "\x00\x27" ++ packet, compat.net.makeDeadlineNs(2000));
        try client.sendAll(sockets[6], "\x00\x27" ++ packet, compat.net.makeDeadlineNs(2000));
    }
    const udp = try socket.socket(socket.AF.INET, socket.SOCK.DGRAM, socket.IPPROTO.UDP);
    defer socket.close(udp);
    const address = compat.dns_resolve.initIp4(.{ 127, 0, 0, 1 }, ports[0]);
    for (0..32) |_| _ = try compat.net.sendto(udp, packet, 0, address.sockaddrConst(), address.getOsSockLen());
    try waitForUpstreamLog(&tmp, "执行动作: type=reject_drop", 34);
    connected -= 1;
    socket.close(sockets[connected]);
    sockets[connected] = try connect(ports[0]);
    connected += 1;
    // The earlier burst can exceed 35 already; observe this reused connection's own query.
    const reused_packet = try client.buildDnsQuery(a, 0x1235, "reused.shutdown.test", 1);
    const reused_frame = try a.alloc(u8, reused_packet.len + 2);
    std.mem.writeInt(u16, reused_frame[0..2], @intCast(reused_packet.len), .big);
    @memcpy(reused_frame[2..], reused_packet);
    try client.sendAll(sockets[6], reused_frame, compat.net.makeDeadlineNs(2000));
    try waitForUpstreamLog(&tmp, "查询完成: domain=reused.shutdown.test qtype=1 result=rejected_drop", 1);
    try process.stopGracefully(&child);
    const log = try tmp.dir().readFileAlloc(std.testing.io, "wizdns-config.json.stderr.log", a, .limited(1024 * 1024));
    for ([_][]const u8{ "收到退出信号", "正在优雅关闭", "服务主循环退出", "event backend: owner=resolver id=0 kind=", "event backend: owner=metrics_http id=0 kind=", "event backend: owner=UDP id=0 kind=", "event backend: owner=TCP id=" }) |message| try std.testing.expect(std.mem.indexOf(u8, log, message) != null);
    for (sockets) |fd| {
        // A closed peer can leave DNS replies or TLS alerts in the receive buffer.
        var buffer: [4096]u8 = undefined;
        var received: usize = 0;
        while (true) {
            const count = compat.net.recv(fd, &buffer, 0) catch |err| switch (err) {
                error.ConnectionReset => break,
                else => return err,
            };
            if (count == 0) break;
            received += count;
            try std.testing.expect(received <= 64 * 1024);
        }
    }
    if (fault != null) {
        try process.expectPollBackend(&tmp, "wizdns-config.json.stderr.log");
        for ([_][]const u8{ "metrics_http", "UDP", "TCP", "DoT", "DoH-stream", "HTTP/1.1", "HTTP/2", "QUIC-socket", "QUIC-connection", "resolver" }) |owner| try std.testing.expect(std.mem.indexOf(u8, log, try a.print("event backend: owner={s} id=", .{owner})) != null);
        try std.testing.expectEqual(@as(usize, 2), std.mem.count(u8, log, "event backend: owner=QUIC-socket id=0 kind=poll"));
        for (0..2) |id| try std.testing.expectEqual(@as(usize, 2), std.mem.count(u8, log, try a.print("event backend: owner=QUIC-connection id={d} kind=poll", .{id})));
    }
    try process.stopGracefully(&upstream);
}
test "process shutdown: pending UDP TCP TLS QUIC and metrics owners close without deadline expiry" {
    try shutdown(null);
}
test "process capability: unavailable event syscalls use poll and resource exhaustion remains fatal" {
    try process_trace.requireSupported();
    for (std.enums.values(process_trace.Capability)) |capability| {
        var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
        defer arena.deinit();
        const a = arena.allocator();
        try shutdown(.{ .capability = capability, .failure = .unavailable });
        var tmp = tmpdir.Tmp.init();
        defer tmp.deinit();
        const cfg = try configuration(a, @embedFile("../data/signal_shutdown/upstream.json"), .{ 0, @as(u16, 0), 0, 0 });
        var child = try process.spawnWithConfigFault(&tmp, "failure.json", cfg, .{ .capability = capability, .failure = .resource_exhausted });
        defer process.cleanupChild(&child);
        const term = try process.waitForExit(&child, 10000);
        try std.testing.expect(term != .exited or term.exited != 0);
        const log = try tmp.dir().readFileAlloc(std.testing.io, "wizdns-failure.json.stderr.log", a, .limited(1024 * 1024));
        try std.testing.expect(std.mem.indexOf(u8, log, "EventBackendFailed") != null);
        try std.testing.expect(std.mem.indexOf(u8, log, "kind=poll") == null);
    }
}
