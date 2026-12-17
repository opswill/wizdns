// Test support for case execute.

const std = @import("std");

const tmpdir = @import("../../support/core/tmpdir.zig");
const process_runner = @import("../../support/core/process_runner.zig");
const spec = @import("case_spec.zig");
const tls_fixtures = @import("../../support/tls/fixtures.zig");
const transport = @import("case_transport.zig");
const case_upstream = @import("case_upstream.zig");

fn resolveMockUdpBehavior(cfg: spec.MockUdpConfig) !case_upstream.UdpMockUpstreamServer.Behavior {
    const has_reject = cfg.reject_rcode != null;
    const has_fixed_a = cfg.fixed_a != null;
    if (cfg.reply) |reply| {
        if (has_reject or has_fixed_a or reply.rcode > 15) return error.InvalidCaseSpec;
        return .{ .reply = reply };
    }
    if (has_reject == has_fixed_a) return error.InvalidCaseSpec;

    if (cfg.reject_rcode) |rcode| {
        if (rcode > 15) return error.InvalidCaseSpec;
        return .{ .reject = rcode };
    }

    const fixed_a = cfg.fixed_a orelse return error.InvalidCaseSpec;
    return .{ .fixed_a = @import("wizdns").wire.dns.ip_literal.parseIpv4(fixed_a.answer_ip) catch return error.InvalidCaseSpec };
}

pub fn runCase(files: spec.CaseFiles) !void {
    const allocator = std.testing.allocator;

    var parsed_q = try spec.parseJson(spec.QueryList, allocator, files.queries_json);
    defer parsed_q.deinit();
    var parsed_e = try spec.parseJson(spec.ExpectList, allocator, files.expect_json);
    defer parsed_e.deinit();

    const queries = parsed_q.value.queries;
    const expects = parsed_e.value.expect;
    const mock_udp_cfg = parsed_e.value.mock_udp;
    if (expects.len != queries.len or queries.len == 0) {
        std.debug.print("[case {s}] invalid query/expect counts: {d}/{d}\n", .{ files.name, queries.len, expects.len });
        return error.InvalidCaseSpec;
    }
    if (queries.len > 0x4000) return error.InvalidCaseSpec;
    for (queries, expects) |query, expected| {
        const protocol = @import("wizdns").wire.dns_transport.Protocol.fromString(query.protocol) orelse return error.InvalidCaseSpec;
        if (query.timeout_ms == 0 or expected.rcode > 0xFFF or
            (expected.timeout and (expected.rcode != 0 or expected.answer_ip != null or expected.answer_ttl != null or
                (protocol != .udp and protocol != .tcp)))) return error.InvalidCaseSpec;
    }

    var tmp = tmpdir.Tmp.init();
    defer tmp.deinit();
    try tls_fixtures.writeDefaultTlsFixtures(&tmp);

    var mock_udp: ?case_upstream.UdpMockUpstreamServer = null;
    defer if (mock_udp) |*server| server.deinit();

    const needs_mock_udp = std.mem.find(u8, files.config_json, "__MOCK_UDP_UPSTREAM_PORT__") != null;
    var mock_udp_port_str: ?[]u8 = null;
    defer if (mock_udp_port_str) |port_str| allocator.free(port_str);

    if (needs_mock_udp != (mock_udp_cfg != null)) {
        std.debug.print("[case {s}] mock_udp 配置与 __MOCK_UDP_UPSTREAM_PORT__ 占位符不一致\n", .{files.name});
        return error.InvalidCaseSpec;
    }

    if (mock_udp_cfg) |cfg| {
        mock_udp = .{};
        const behavior = try resolveMockUdpBehavior(cfg);
        try mock_udp.?.init(0, behavior);
        mock_udp_port_str = try allocator.print("{d}", .{mock_udp.?.port});
    }

    const port_fields = .{
        .{ "udp", "__UDP_PORT__" },   .{ "tcp", "__TCP_PORT__" },
        .{ "dot", "__DOT_PORT__" },   .{ "doh", "__DOH_PORT__" },
        .{ "doh3", "__DOH3_PORT__" }, .{ "doq", "__DOQ_PORT__" },
    };
    var ports = std.mem.zeroes(transport.ListenerPorts);
    var cfg = try allocator.dupe(u8, files.config_json);
    defer allocator.free(cfg);
    inline for (port_fields) |binding| {
        const replaced = try std.mem.replaceOwned(u8, allocator, cfg, "\"" ++ binding[1] ++ "\"", "0");
        allocator.free(cfg);
        cfg = replaced;
    }
    if (mock_udp_port_str) |port_str| {
        const replaced = try std.mem.replaceOwned(u8, allocator, cfg, "\"__MOCK_UDP_UPSTREAM_PORT__\"", port_str);
        allocator.free(cfg);
        cfg = replaced;
    }
    try tmpdir.writeFile(tmp.dir(), "config.json", cfg);

    var child = try process_runner.spawnWizdns(tmp.dir(), "config.json");
    defer process_runner.cleanupChild(&child);
    process_runner.waitForStartup(&tmp, "dns.log") catch |err| {
        // A rejected startup may correctly exit nonzero; reap it before normal service cleanup.
        _ = process_runner.waitForExit(&child, 10000) catch |wait_err| {
            child.kill(std.testing.io);
            std.log.err("failed startup did not exit: {t}", .{wait_err});
        };
        return err;
    };
    const ListenerConfig = struct { listeners: []const struct { name: []const u8, port: std.json.Value } };
    var original = try std.json.parseFromSlice(ListenerConfig, allocator, files.config_json, .{ .ignore_unknown_fields = true });
    defer original.deinit();
    for (original.value.listeners) |listener| {
        if (listener.port != .string) continue;
        inline for (port_fields) |binding| {
            if (std.mem.eql(u8, listener.port.string, binding[1])) {
                @field(ports, binding[0]) = try process_runner.listenerPort(&tmp, "dns.log", listener.name);
            }
        }
    }
    for (queries, 0..) |query, idx| {
        const id: u16 = @intCast(0xC000 + idx);
        transport.runSingleQuery(query, expects[idx], ports, id) catch |err| {
            std.debug.print("[case {s}] query[{d}] failed: {s}\n", .{ files.name, idx, @errorName(err) });
            return err;
        };
    }
    try process_runner.stopGracefully(&child);
}
