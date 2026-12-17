// Local process contract tests for case listener to upstream matrix.

const std = @import("std");
const process_trace = @import("../../support/platform/process_trace.zig");
const tmpdir = @import("../../support/core/tmpdir.zig");
const dns_client_runtime = @import("../support/dns_client_runtime.zig");
const dns_client_classic = @import("../support/dns_client_classic.zig");
const dns_client_async_protocols = @import("../support/dns_client_async_protocols.zig");
const listener_matrix = @import("../../support/listener_matrix.zig");
const tls_fixtures = @import("../../support/tls/fixtures.zig");
const process_runner = @import("../../support/core/process_runner.zig");
const fixtures = @import("../../support/scenario_fixtures.zig");
const upstream_fakes = @import("../support/upstream_fakes.zig");

const UpstreamKind = enum {
    udp_fake,
    tcp_fake,
    dot_fake,
    managed_listener,
};

const UpstreamCase = struct {
    label: []const u8,
    kind: UpstreamKind,
    upstream_protocol: []const u8,
    managed_listener_protocol: []const u8 = "",
    managed_tls_extra_json: []const u8 = "",
    upstream_extra_json: []const u8 = "",
};

const upstream_cases = [_]UpstreamCase{
    .{ .label = "udp-upstream", .kind = .udp_fake, .upstream_protocol = "udp" },
    .{ .label = "tcp-upstream", .kind = .tcp_fake, .upstream_protocol = "tcp" },
    .{ .label = "dot-upstream", .kind = .dot_fake, .upstream_protocol = "dot", .upstream_extra_json = ", \"tls\": { \"insecure_skip_verify\": true, \"min_version\": \"1.2\" }" },
    .{ .label = "doh1-upstream", .kind = .managed_listener, .upstream_protocol = "doh", .managed_listener_protocol = "doh", .managed_tls_extra_json = ", \"alpn_protocols\": [\"http/1.1\"]", .upstream_extra_json = ", \"tls\": { \"insecure_skip_verify\": true, \"min_version\": \"1.2\", \"alpn_protocols\": [\"http/1.1\"] }" },
    .{ .label = "doh2-upstream", .kind = .managed_listener, .upstream_protocol = "doh", .managed_listener_protocol = "doh", .managed_tls_extra_json = ", \"alpn_protocols\": [\"h2\"]", .upstream_extra_json = ", \"tls\": { \"insecure_skip_verify\": true, \"min_version\": \"1.2\", \"alpn_protocols\": [\"h2\"] }" },
    .{ .label = "doh3-upstream", .kind = .managed_listener, .upstream_protocol = "doh", .managed_listener_protocol = "doh", .managed_tls_extra_json = ", \"min_version\": \"1.3\", \"alpn_protocols\": [\"h3\"]", .upstream_extra_json = ", \"tls\": { \"insecure_skip_verify\": true, \"min_version\": \"1.3\", \"alpn_protocols\": [\"h3\"] }" },
    .{ .label = "doq-upstream", .kind = .managed_listener, .upstream_protocol = "doq", .managed_listener_protocol = "doq", .managed_tls_extra_json = ", \"min_version\": \"1.3\"", .upstream_extra_json = ", \"tls\": { \"insecure_skip_verify\": true, \"min_version\": \"1.3\" }" },
};

fn allocMainConfig(allocator: std.mem.Allocator, listeners_json: []const u8, upstream: UpstreamCase, upstream_port: u16) ![]u8 {
    return allocator.print(
        \\
        \\{{
        \\  "global": {{ "log": {{ "level": "info", "output": "dns-main.log" }} }},
        \\  "listeners": [
        \\{s}
        \\  ],
        \\  "upstreams": [
        \\    {{ "server": {{ "name": "u1", "address": "127.0.0.1", "protocol": "{s}", "port": {d}, "timeout": 8000{s} }} }}
        \\  ],
        \\  "rules": []
        \\}}
    ,
        .{ listeners_json, upstream.upstream_protocol, upstream_port, upstream.upstream_extra_json },
    );
}

fn allocRejectListenerConfig(allocator: std.mem.Allocator, upstream: UpstreamCase, port: u16) ![]u8 {
    return allocator.print(
        \\
        \\{{
        \\  "global": {{ "log": {{ "level": "debug", "output": "dns-upstream.log" }} }},
        \\  "listeners": [
        \\    {{
        \\      "name": "upstream",
        \\      "protocol": "{s}",
        \\      "port": {d},
        \\      "address": "127.0.0.1",
        \\      "tls": {{ "cert_file": "server.crt", "key_file": "server.key"{s} }}
        \\    }}
        \\  ],
        \\  "upstreams": [
        \\    {{ "server": {{ "name": "dummy", "address": "127.0.0.1", "protocol": "udp", "port": 9 }} }}
        \\  ],
        \\  "rules": [
        \\    {{
        \\      "name": "reject-all",
        \\      "request": [
        \\        {{
        \\          "match": {{ "listener": ["upstream"] }},
        \\          "actions": [ {{ "reject": {{ "rcode": "REFUSED" }} }} ]
        \\        }}
        \\      ]
        \\    }}
        \\  ]
        \\}}
    ,
        .{ upstream.managed_listener_protocol, port, upstream.managed_tls_extra_json },
    );
}

fn queryListener(listener: listener_matrix.Case, port: u16, qname: []const u8, query_id: u16) !void {
    return switch (listener.client) {
        .udp => dns_client_classic.queryDnsOverUdpExpectRcode(port, qname, 5, query_id),
        .tcp => dns_client_classic.queryDnsOverTcpExpectRcode(port, qname, 5, query_id),
        .dot => dns_client_classic.queryDnsOverDotExpectRcode(port, qname, 5, query_id),
        .doh1 => dns_client_classic.queryDnsOverDohExpectRcode(port, qname, 5, query_id),
        .doh2 => dns_client_async_protocols.queryDnsOverDohH2ExpectRcode(port, qname, 5, query_id),
        .doh3 => dns_client_async_protocols.queryDnsOverDoh3ExpectRcode(port, qname, 5, query_id),
        .doq => dns_client_async_protocols.queryDnsOverDoqExpectRcode(port, qname, 5, query_id),
    };
}

fn runListenerQueries(listeners: []const listener_matrix.BoundCase, upstream: UpstreamCase, upstream_idx: usize) !void {
    for (listeners, 0..) |listener, listener_idx| {
        const qname = try std.testing.allocator.print("{s}.{s}.case.test", .{ listener.spec.label, upstream.label });
        defer std.testing.allocator.free(qname);
        const query_id: u16 = @intCast(0x5000 + upstream_idx * 0x0100 + listener_idx + 1);
        try queryListener(listener.spec, listener.port, qname, query_id);
    }
}

fn runUpstreamCase(upstream: UpstreamCase, upstream_idx: usize, force_poll: bool, block_send: bool) !void {
    const spawn: *const fn (*tmpdir.Tmp, []const u8, []const u8) anyerror!std.process.Child = if (block_send) process_runner.spawnWithConfigBlockedSend else if (force_poll) process_runner.spawnWithConfigPoll else process_runner.spawnWithConfig;
    var tmp = tmpdir.Tmp.init();
    defer tmp.deinit();
    try tls_fixtures.writeDefaultTlsFixtures(&tmp);

    var udp_server: fixtures.CountingUdpServer = .{};
    var tcp_server: upstream_fakes.TcpUpstreamServer = .{};
    var dot_server: upstream_fakes.DotUpstreamServer = .{};
    var use_udp_server = false;
    var use_tcp_server = false;
    var use_dot_server = false;
    defer if (use_udp_server) udp_server.deinit();
    defer if (use_tcp_server) tcp_server.deinit();
    defer if (use_dot_server) dot_server.deinit();

    var upstream_child: ?std.process.Child = null;
    defer if (upstream_child) |*child| child.kill(std.testing.io);

    const upstream_port: u16 = switch (upstream.kind) {
        .udp_fake => blk: {
            try udp_server.init(0, .{ .reject = .{ .rcode = 5 } });
            use_udp_server = true;
            break :blk udp_server.port;
        },
        .tcp_fake => blk: {
            try tcp_server.init(0, 5);
            use_tcp_server = true;
            break :blk tcp_server.port;
        },
        .dot_fake => blk: {
            const cert_path = try tmp.pathAlloc(std.testing.allocator, "server.crt");
            defer std.testing.allocator.free(cert_path);
            const key_path = try tmp.pathAlloc(std.testing.allocator, "server.key");
            defer std.testing.allocator.free(key_path);
            try dot_server.init(0, cert_path, key_path, 5);
            use_dot_server = true;
            break :blk dot_server.port;
        },
        .managed_listener => blk: {
            const cfg = try allocRejectListenerConfig(std.testing.allocator, upstream, 0);
            defer std.testing.allocator.free(cfg);
            upstream_child = try spawn(&tmp, "config-upstream.json", cfg);
            try process_runner.waitForStartup(&tmp, "dns-upstream.log");
            break :blk try process_runner.listenerPort(&tmp, "dns-upstream.log", "upstream");
        },
    };

    var listeners: [listener_matrix.cases.len]listener_matrix.BoundCase = undefined;
    for (listener_matrix.cases, &listeners) |spec, *listener| listener.* = .{ .spec = spec, .port = 0 };
    const listeners_json = try listener_matrix.allocListenersJson(std.testing.allocator, "case-", listeners[0..]);
    defer std.testing.allocator.free(listeners_json);

    const cfg = try allocMainConfig(std.testing.allocator, listeners_json, upstream, upstream_port);
    defer std.testing.allocator.free(cfg);

    var main_child = try spawn(&tmp, "config-main.json", cfg);
    defer process_runner.cleanupChild(&main_child);

    try process_runner.waitForStartup(&tmp, "dns-main.log");
    for (&listeners) |*listener| {
        const name = try std.testing.allocator.print("case-{s}", .{listener.spec.name});
        defer std.testing.allocator.free(name);
        listener.port = try process_runner.listenerPort(&tmp, "dns-main.log", name);
    }
    runListenerQueries(listeners[0..], upstream, upstream_idx) catch |err| {
        main_child.kill(std.testing.io);
        if (upstream_child) |*child| child.kill(std.testing.io);
        return err;
    };
    try process_runner.stopGracefully(&main_child);
    if (upstream_child) |*child| try process_runner.stopGracefully(child);
    if (block_send) try process_trace.expectInjectedSend(&tmp, "config-main.json.send.trace");
    if (force_poll) {
        try process_runner.expectPollBackend(&tmp, "dns-main.log");
        if (upstream.kind == .managed_listener) try process_runner.expectPollBackend(&tmp, "dns-upstream.log");
    }
}

test "case: all listener protocols forward to all local upstream protocols" {
    for (upstream_cases, 0..) |upstream, upstream_idx| {
        try runUpstreamCase(upstream, upstream_idx, false, false);
    }
}

test "case: poll fallback forwards every listener protocol to every local upstream protocol" {
    try process_trace.requireSupported();
    for (upstream_cases, 0..) |upstream, upstream_idx| try runUpstreamCase(upstream, upstream_idx, true, false);
}

test "case: datagram send WouldBlock preserves all listener to upstream protocol queries" {
    try process_trace.requireSupported();
    for (upstream_cases, 0..) |upstream, upstream_idx| try runUpstreamCase(upstream, upstream_idx, false, true);
}
