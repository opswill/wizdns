// UDP round-robin processing keeps same-source and same-TXID datagrams independent.
const std = @import("std");
const wizdns = @import("wizdns");
const compat = wizdns.platform.compat;
const process = @import("../../support/core/process_runner.zig");
const tmpdir = @import("../../support/core/tmpdir.zig");
const runtime = @import("../support/dns_client_runtime.zig");
const dns = wizdns.wire.dns;

test "case: UDP owners process same-source same-TXID requests with W=1 2 4 8" {
    const a = std.testing.allocator;
    for ([_]usize{ 1, 2, 4, 8 }) |workers| {
        var tmp = tmpdir.Tmp.init();
        defer tmp.deinit();
        const cfg = try a.print(
            \\{{"global":{{"log":{{"level":"info","output":"dns.log"}}}},
            \\"listeners":[{{"name":"udp","protocol":"udp","address":"127.0.0.1","port":0,"worker_count":{d},"query_concurrency":128}}],
            \\"upstreams":[{{"server":{{"name":"unused","protocol":"udp","address":"127.0.0.1","port":9}}}}],
            \\"rules":[{{"name":"local","request":[{{"match":{{"qname":{{"suffix":["owner.test"]}}}},"actions":[{{"reject":{{"rcode":"NXDOMAIN"}}}}]}}]}}]}}
        , .{workers});
        defer a.free(cfg);
        var child = try process.spawnWithConfig(&tmp, "config.json", cfg);
        defer process.cleanupChild(&child);
        try process.waitForStartup(&tmp, "dns.log");
        const port = try process.listenerPort(&tmp, "dns.log", "udp");
        const fd = try compat.socket.socket(compat.socket.AF.INET, compat.socket.SOCK.DGRAM, compat.socket.IPPROTO.UDP);
        defer compat.socket.close(fd);
        var addr = compat.dns_resolve.initIp4(.{ 127, 0, 0, 1 }, port);
        try compat.socket.connect(fd, addr.sockaddrConst(), addr.getOsSockLen());
        var packets: [32][]u8 = undefined;
        var initialized: usize = 0;
        defer for (packets[0..initialized]) |packet| a.free(packet);
        for (&packets, 0..) |*packet, i| {
            const name = try a.print("request-{d}.owner.test", .{i});
            defer a.free(name);
            packet.* = try runtime.buildDnsQuery(a, 7, name, 1);
            initialized += 1;
            try std.testing.expectEqual(packet.len, try compat.net.send(fd, packet.*, 0));
        }
        var received: [32]bool = @splat(false);
        const deadline = compat.net.makeDeadlineNs(5000);
        for (0..packets.len) |_| {
            try compat.net.waitSocketUntil(fd, @intCast(compat.poll.POLL.IN), deadline);
            var bytes: [4096]u8 = undefined;
            const len = try compat.net.recv(fd, &bytes, 0);
            const header = try dns.parseHeader(bytes[0..len]);
            try std.testing.expectEqual(@as(u16, 7), header.id);
            try std.testing.expectEqual(@as(u4, 3), header.rcode);
            var found = false;
            for (packets, 0..) |packet, i| {
                if (len != packet.len or !std.mem.eql(u8, bytes[12..len], packet[12..])) continue;
                try std.testing.expect(!received[i]);
                received[i] = true;
                found = true;
                break;
            }
            try std.testing.expect(found);
        }
        try process.stopGracefully(&child);
        const log = try tmp.dir().readFileAlloc(std.testing.io, "dns.log", a, .limited(1024 * 1024));
        defer a.free(log);
        if (compat.socket.supportsUdpReusePortLoadBalance()) {
            var total_requests: usize = 0;
            for (0..workers) |id| {
                const prefix = try a.print("UDP owner 统计: owner={d} requests=", .{id});
                defer a.free(prefix);
                const pos = std.mem.find(u8, log, prefix) orelse return error.TestUnexpectedResult;
                const rest = log[pos + prefix.len ..];
                const end = std.mem.indexOfAny(u8, rest, "\r\n ") orelse rest.len;
                total_requests += try std.fmt.parseInt(usize, rest[0..end], 10);
            }
            try std.testing.expectEqual(packets.len, total_requests);
        } else {
            for (0..workers) |id| {
                const evidence = try a.print("UDP owner 统计: owner={d} requests={d}", .{ id, packets.len / workers });
                defer a.free(evidence);
                try std.testing.expect(std.mem.find(u8, log, evidence) != null);
            }
        }
    }
}

test "case: UDP shared Q rejects local replies while forwarding is pending and drains on stop" {
    const a = std.testing.allocator;
    const fixtures = @import("../../support/scenario_fixtures.zig");
    var upstream: fixtures.CountingUdpServer = .{};
    try upstream.init(0, .no_response);
    defer upstream.deinit();
    const Case = struct { workers: usize, capacity: usize };
    for ([_]Case{
        .{ .workers = 1, .capacity = 1 },
        .{ .workers = 4, .capacity = 1 },
        .{ .workers = 4, .capacity = 32 },
    }) |case| {
        var tmp = tmpdir.Tmp.init();
        defer tmp.deinit();
        const cfg = try a.print(
            \\{{"global":{{"log":{{"level":"info","output":"dns.log"}}}},
            \\"listeners":[{{"name":"udp","protocol":"udp","address":"127.0.0.1","port":0,"worker_count":{d},"query_concurrency":{d}}}],
            \\"upstreams":[{{"server":{{"name":"pending","protocol":"udp","address":"127.0.0.1","port":{d},"timeout":60000}}}}],
            \\"rules":[{{"name":"local","request":[{{"match":{{"qname":{{"full":["local.owner.test"]}}}},"actions":[{{"reject":{{"rcode":"NXDOMAIN"}}}}]}}]}}]}}
        , .{ case.workers, case.capacity, upstream.port });
        defer a.free(cfg);
        var child = try process.spawnWithConfig(&tmp, "config.json", cfg);
        defer process.cleanupChild(&child);
        try process.waitForStartup(&tmp, "dns.log");
        const port = try process.listenerPort(&tmp, "dns.log", "udp");
        const fd = try compat.socket.socket(compat.socket.AF.INET, compat.socket.SOCK.DGRAM, compat.socket.IPPROTO.UDP);
        defer compat.socket.close(fd);
        var addr = compat.dns_resolve.initIp4(.{ 127, 0, 0, 1 }, port);
        try compat.socket.connect(fd, addr.sockaddrConst(), addr.getOsSockLen());
        const pending = try runtime.buildDnsQuery(a, 7, "pending.owner.test", 1);
        defer a.free(pending);
        const local = try runtime.buildDnsQuery(a, 7, "local.owner.test", 1);
        defer a.free(local);
        // A single source maps to one reuseport socket and must be able to use all Q.
        for (0..case.capacity) |_| try std.testing.expectEqual(pending.len, try compat.net.send(fd, pending, 0));
        try std.testing.expectEqual(local.len, try compat.net.send(fd, local, 0));
        try compat.net.waitSocketUntil(fd, @intCast(compat.poll.POLL.IN), compat.net.makeDeadlineNs(5000));
        var bytes: [4096]u8 = undefined;
        const len = try compat.net.recv(fd, &bytes, 0);
        const header = try dns.parseHeader(bytes[0..len]);
        try std.testing.expectEqual(@as(u4, 2), header.rcode);
        try std.testing.expectEqualSlices(u8, local[12..], bytes[12..len]);
        try process.stopGracefully(&child);
    }
}
