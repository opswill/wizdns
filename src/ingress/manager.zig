// Listener thread startup, shared admission and shutdown.
const std = @import("std");
const config = @import("../config/mod.zig");
const tcp = @import("tcp/listener.zig");
const udp = @import("udp/listener.zig");
const dot = @import("dot/listener.zig");
const doh = @import("doh/listener.zig");
const doh3 = @import("doh/h3/listener.zig");
const doq = @import("doq/listener.zig");
const wire = @import("../wire/mod.zig");
const alpn = wire.alpn;
const dns_transport = wire.dns_transport;
const listener_limits = @import("../runtime/limits.zig");
const runtime_startup = @import("../runtime/startup_latch.zig");
const lifecycle = @import("../runtime/listener/lifecycle.zig");
const stop_source = @import("../runtime/stop_source.zig");
const runtime_threading = @import("../runtime/threading.zig");
const query_mod = @import("../query/mod.zig");
const logger = @import("../observability/logger.zig");
const platform = @import("../platform/mod.zig");
const dns_resolve = platform.compat.dns_resolve;
const compat_signal = platform.compat.signal;

const Capacity = @import("../runtime/capacity.zig").Capacity;

pub const Plan = struct {
    listener: config.types.Listener,
    address: dns_resolve.Address,
    runtime: listener_limits.ListenerRuntime,
    h3_runtime: ?listener_limits.ListenerRuntime = null,
    http: alpn.DohVersions = .{},
};

const SCOPE = "listener.manager";

pub const Manager = struct {
    const Admission = struct { queries: Capacity, connections: Capacity };

    threads: std.ArrayList(std.Thread),
    capacities: []Admission,
    startup_latch: *runtime_startup.StartupLatch,
    // Borrowed until all listener threads have joined.
    stop: *stop_source.Source,

    fn stopSpawnedThreads(stop: *stop_source.Source, threads: []const std.Thread) void {
        compat_signal.requestStop();
        stop.stop();
        for (threads) |t| {
            t.join();
        }
    }

    const Endpoint = struct {
        protocol: dns_transport.Protocol,
        name: []const u8,
    };

    fn endpoints(plan: Plan) []const Endpoint {
        const stream: Endpoint = .{ .protocol = .doh, .name = "DoH" };
        const h3: Endpoint = .{ .protocol = .doh3, .name = "DoH/3" };
        return switch (dns_transport.Protocol.fromConfigString(plan.listener.protocol).?) {
            .tcp => &.{.{ .protocol = .tcp, .name = "TCP" }},
            .udp => &.{.{ .protocol = .udp, .name = "UDP" }},
            .dot => &.{.{ .protocol = .dot, .name = "DoT" }},
            .doq => &.{.{ .protocol = .doq, .name = "DoQ" }},
            .doh => blk: {
                const has_stream = plan.http.http1 or plan.http.http2;
                std.debug.assert(has_stream or plan.http.http3);
                if (!has_stream) break :blk &.{h3};
                if (!plan.http.http3) break :blk &.{stream};
                break :blk &.{ stream, h3 };
            },
            .doh1, .doh2, .doh3 => unreachable,
        };
    }

    fn runSafe(
        endpoint: Endpoint,
        plan: Plan,
        dispatcher: *query_mod.Dispatcher,
        context_in: lifecycle.Context,
        allocator: std.mem.Allocator,
    ) void {
        var context = context_in;
        const addr = plan.address;
        const name = plan.listener.name;
        const tls = plan.listener.tls;
        const result = switch (endpoint.protocol) {
            .tcp => tcp.run(addr, dispatcher, name, &context, plan.runtime, allocator),
            .udp => udp.run(addr, dispatcher, name, &context, plan.runtime, allocator),
            .dot => dot.run(addr, dispatcher, name, &context, tls.?, plan.runtime, allocator),
            .doq => doq.run(addr, dispatcher, name, &context, tls.?, plan.runtime, allocator),
            .doh => doh.run(addr, dispatcher, name, &context, tls.?, plan.runtime, plan.http, allocator),
            .doh3 => blk: {
                var h3_tls = tls.?;
                h3_tls.min_version = "1.3";
                h3_tls.alpn_protocols = alpn.DOH3_ALPN[0..];
                break :blk doh3.run(addr, dispatcher, name, &context, h3_tls, plan.h3_runtime orelse plan.runtime, allocator);
            },
            .doh1, .doh2 => unreachable,
        };
        result catch |err| {
            logger.err(SCOPE, "监听器运行失败: protocol={s} name={s} error={s}", .{ endpoint.name, name, @errorName(err) });
            context.startup_latch.markFailed();
            context.stop_source.stop();
            compat_signal.requestFailure();
        };
    }

    /// Borrow stop through deinit; application owns the signal relay and source storage.
    pub fn init(
        allocator: std.mem.Allocator,
        plans: []const Plan,
        dispatcher: *query_mod.Dispatcher,
        stop: *stop_source.Source,
    ) !Manager {
        var total_runtimes: usize = 0;
        for (plans) |plan| total_runtimes += endpoints(plan).len;

        const capacities = try allocator.alloc(Admission, plans.len);
        errdefer allocator.free(capacities);
        for (plans, capacities) |plan, *capacity| capacity.* = .{ .queries = .{ .limit = plan.runtime.capacity }, .connections = .{ .limit = plan.runtime.capacity } };

        var threads = try std.ArrayList(std.Thread).initCapacity(allocator, total_runtimes);
        errdefer threads.deinit(allocator);

        const latch = try allocator.create(runtime_startup.StartupLatch);
        errdefer allocator.destroy(latch);
        latch.* = try runtime_startup.StartupLatch.init();
        errdefer latch.deinit();
        // Workers borrow the latch and admission counters until joined.
        errdefer stopSpawnedThreads(stop, threads.items);

        for (plans, capacities) |plan, *capacity| {
            var addr_buf: [dns_resolve.address_text_max_len]u8 = undefined;
            const addr_str = dns_resolve.formatAddress(&addr_buf, &plan.address) catch "<invalid-address>";
            for (endpoints(plan), 0..) |endpoint, i| {
                logger.info(SCOPE, "准备启动监听器: protocol={s} addr={s} name={s}", .{ endpoint.name, addr_str, plan.listener.name });
                const context: lifecycle.Context = .{
                    .startup_latch = latch,
                    .stop_source = stop,
                    .queries = &capacity.queries,
                    .connections = &capacity.connections,
                    .report_query_capacity = i == 0,
                };
                const thread = try runtime_threading.spawn(runSafe, .{ endpoint, plan, dispatcher, context, allocator });
                threads.appendAssumeCapacity(thread);
            }
        }

        logger.info(SCOPE, "等待监听器启动完成: total={d}", .{total_runtimes});
        latch.waitForCount(total_runtimes, runtime_startup.DEFAULT_WAIT_TIMEOUT_MS) catch |err| {
            const ready = latch.ready_count.load(.acquire);
            const failed = latch.failed_count.load(.acquire);
            if (err == error.ListenerStartupFailed) {
                logger.err(SCOPE, "监听器启动失败: ready={d}/{d} failed={d}", .{ ready, total_runtimes, failed });
            } else if (err == error.ListenerStartupTimeout) {
                logger.err(SCOPE, "监听器启动超时: ready={d}/{d} timeout_ms={d}", .{ ready, total_runtimes, runtime_startup.DEFAULT_WAIT_TIMEOUT_MS });
            }
            return err;
        };

        logger.info(SCOPE, "所有监听器已启动完成", .{});

        return Manager{ .threads = threads, .capacities = capacities, .startup_latch = latch, .stop = stop };
    }

    pub fn deinit(self: *Manager, allocator: std.mem.Allocator) void {
        stopSpawnedThreads(self.stop, self.threads.items);
        for (self.capacities) |*capacity| {
            std.debug.assert(capacity.queries.active.load(.acquire) == 0);
            std.debug.assert(capacity.connections.active.load(.acquire) == 0);
        }
        allocator.free(self.capacities);
        self.threads.deinit(allocator);
        self.startup_latch.deinit();
        allocator.destroy(self.startup_latch);
    }
};
