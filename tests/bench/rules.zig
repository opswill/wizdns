// Resource and rule scale fixtures share production operations with the small module benchmarks.
const std = @import("std");
const wiz = @import("wizdns");
const bench = @import("main.zig");
const core = @import("core.zig");
const a = std.heap.c_allocator;
const types = wiz.config.types;
pub const Scale = enum { build_100k, domain_hit_100k, domain_miss_100k, cidr_hit_1k, cidr_miss_1k, suffix_1k, regex_100, exact_1k, miss_1k };
fn timed(report: *bench.Report, module: []const u8, comptime task: Scale, ctx: anytype) !void {
    try @import("measure.zig").timed(scaleOperation, "rules", if (task == .build_100k) "index" else "lookup", report, module, task, ctx);
}

fn scaleOperation(comptime task: Scale, ctx: anytype, i: usize) !void {
    switch (task) {
        .build_100k => try core.operation(.build_domain_index, ctx, i),
        .domain_hit_100k => try core.operation(.domain_hit, ctx, i),
        .domain_miss_100k => try core.operation(.domain_miss, ctx, i),
        .cidr_hit_1k => try core.operation(.cidr_ipv4, ctx, i),
        .cidr_miss_1k => try core.operation(.cidr_miss, ctx, i),
        .suffix_1k, .regex_100, .exact_1k, .miss_1k => try core.operation(.indexed_last, ctx, i),
    }
}

pub fn run(report: *bench.Report) !void {
    try bench.progress("[rules] domain and address resources, exact, suffix and regex rules\n", .{});
    var arena = std.heap.ArenaAllocator.init(a);
    defer arena.deinit();
    const mem = arena.allocator();
    const names = try mem.alloc([]const u8, 100000);
    for (names, 0..) |*name, i| name.* = try mem.print("item{d}.example", .{i});
    const list = wiz.resources.types.ResourceConfig{ .name = "list", .type = .@"inline", .format = .domain_list, .source = .{ .@"inline" = .{ .data = names } } };
    try timed(report, "resources", Scale.build_100k, list);
    var manager = try wiz.resources.ResourceManager.init(std.testing.io, a, null);
    defer manager.deinit();
    try manager.addResource(list);
    const networks = try mem.alloc([]const u8, 1000);
    for (networks, 0..) |*name, i| name.* = try mem.print("10.{d}.{d}.0/24", .{ i / 256, i % 256 });
    try manager.addResource(.{ .name = "networks", .type = .@"inline", .format = .addr_list, .source = .{ .@"inline" = .{ .data = networks } } });
    manager.freeze();
    inline for (.{ Scale.domain_hit_100k, Scale.domain_miss_100k }) |task| try timed(report, "resources", task, .{ .manager = &manager, .names = names });
    inline for (.{ Scale.cidr_hit_1k, Scale.cidr_miss_1k }, .{ "10.3.231.1", "192.0.2.1" }) |task, ip|
        try timed(report, "resources", task, .{ .manager = &manager, .addr = try wiz.platform.compat.dns_resolve.parseIpLiteral(ip, 0) });
    inline for (.{ Scale.suffix_1k, Scale.regex_100, Scale.exact_1k, Scale.miss_1k }) |task| {
        const n = if (task == .regex_100) 100 else 1000;
        const rules = try mem.alloc(types.Rule, n);
        const matches = try mem.alloc(types.RequestRule, n);
        const patterns = try mem.alloc([]const u8, n);
        for (rules, matches, 0..) |*rule, *request, i| {
            patterns[i] = if (task == .regex_100) try mem.print("^item{d}[.]example$", .{i}) else names[i];
            const value = patterns[i..][0..1];
            request.* = .{ .match = .{ .qname = switch (task) {
                .regex_100 => .{ .regex = value },
                .suffix_1k => .{ .suffix = value },
                else => .{ .full = value },
            } }, .actions = &.{.{ .reject = .{ .rcode = "NXDOMAIN" } }} };
            rule.* = .{ .name = names[i], .request = matches[i..][0..1] };
        }
        var engine = try wiz.rules.RuleEngine.init(rules, null, a);
        defer engine.deinit();
        const name = if (task == .suffix_1k) "sub.item999.example" else names[if (task == .miss_1k) n else n - 1];
        try timed(report, "rules", task, .{ .engine = &engine, .name = name, .expected = if (task == .miss_1k) @as(?usize, null) else @as(?usize, n - 1) });
    }
}
