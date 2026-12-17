// Runs a canary listener matrix while separating local fixture errors from remote failures.
const std = @import("std");
const listener_matrix = @import("../../support/listener_matrix.zig");
const tmpdir = @import("../../support/core/tmpdir.zig");
const runtime = @import("network_runtime.zig");
const process = @import("../../support/core/process_runner.zig");
const tls_fixtures = @import("../../support/tls/fixtures.zig");

pub const Candidate = struct {
    label: []const u8,
    upstream_json: []const u8,
    timeout_ms: u32,
};

/// Local fixture failures propagate; only query failures become candidate results.
pub fn run(upstream: Candidate, upstream_idx: usize) !?anyerror {
    if (upstream_idx > (std.math.maxInt(u16) - 0xC000 - listener_matrix.cases.len) / 0x100) return error.InvalidCandidateIndex;
    var tmp = tmpdir.Tmp.init();
    defer tmp.deinit();
    try tls_fixtures.writeDefaultTlsFixtures(&tmp);

    var listeners: [listener_matrix.cases.len]listener_matrix.BoundCase = undefined;
    for (listener_matrix.cases, &listeners) |spec, *listener| listener.* = .{ .spec = spec, .port = 0 };
    const listeners_json = try listener_matrix.allocListenersJson(std.testing.allocator, "net-", listeners[0..]);
    defer std.testing.allocator.free(listeners_json);

    const cfg = try std.testing.allocator.print(
        \\
        \\{{
        \\  "global": {{ "log": {{ "level": "debug", "output": "dns.log" }} }},
        \\  "listeners": [
        \\{s}
        \\  ],
        \\  "upstreams": [
        \\    {s}
        \\  ],
        \\  "rules": []
        \\}}
    ,
        .{ listeners_json, upstream.upstream_json },
    );
    defer std.testing.allocator.free(cfg);

    try tmpdir.writeFile(tmp.dir(), "config.json", cfg);

    var child = try process.spawnWizdns(tmp.dir(), "config.json");
    defer child.kill(std.testing.io);

    var completed = false;
    defer if (!completed) {
        // Stop before the test runner inspects failure logs.
        if (child.id != null) process.stopGracefully(&child) catch |err| {
            std.debug.print("[network {s}] shutdown failed: {s}\n", .{ upstream.label, @errorName(err) });
            child.kill(std.testing.io);
        };
    };
    try process.waitForStartup(&tmp, "dns.log");
    for (&listeners) |*listener| {
        const name = try std.testing.allocator.print("net-{s}", .{listener.spec.name});
        defer std.testing.allocator.free(name);
        listener.port = try process.listenerPort(&tmp, "dns.log", name);
    }
    const qname = "example.com";
    for (listeners, 0..) |listener, listener_idx| {
        const tag = try std.testing.allocator.print("network {s}->{s}", .{ listener.spec.label, upstream.label });
        defer std.testing.allocator.free(tag);
        const query_id: u16 = @intCast(0xC000 + upstream_idx * 0x0100 + listener_idx + 1);
        runtime.query(@import("wizdns").wire.dns_transport.Protocol.fromString(@tagName(listener.spec.client)).?, listener.port, qname, 0, query_id, upstream.timeout_ms) catch |err| {
            const failure = try std.testing.allocator.print("[{s}] query failed: {s}; upstream={s}\n", .{ tag, @errorName(err), upstream.upstream_json });
            defer std.testing.allocator.free(failure);
            try tmpdir.writeFile(tmp.dir(), "candidate.log", failure);
            try process.stopGracefully(&child);
            return @as(?anyerror, err);
        };
    }
    try process.stopGracefully(&child);
    completed = true;
    return null;
}
