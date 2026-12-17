// ingress/manager.zig - listener lifecycle manager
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
    const StartupSync = struct {
        refcount: std.atomic.Value(usize),
        startup_latch: runtime_startup.StartupLatch,
        allocator: std.mem.Allocator,

        fn create(allocator: std.mem.Allocator) !*StartupSync {
            const self = try allocator.create(StartupSync);
            errdefer allocator.destroy(self);
            self.* = .{
                .refcount = std.atomic.Value(usize).init(1),
                .startup_latch = try runtime_startup.StartupLatch.init(),
                .allocator = allocator,
            };
            return self;
        }

        fn addRef(self: *StartupSync) void {
            _ = self.refcount.fetchAdd(1, .acq_rel);
        }

        fn release(self: *StartupSync) void {
            if (self.refcount.fetchSub(1, .acq_rel) == 1) {
                self.startup_latch.deinit();
                self.allocator.destroy(self);
            }
        }
    };

    const Admission = struct { queries: Capacity, connections: Capacity };

    threads: std.ArrayList(std.Thread),
    capacities: []Admission,
    startup_sync: *StartupSync,
    // Borrowed until all listener threads have joined.
    stop: *stop_source.Source,

    fn stopSpawnedThreads(stop: *stop_source.Source, threads: []const std.Thread) void {
        compat_signal.requestStop();
        stop.stop();
        for (threads) |t| {
            t.join();
        }
    }

    const RunNoTlsFn = *const fn (
        dns_resolve.Address,
        *query_mod.Dispatcher,
        []const u8,
        *lifecycle.Context,
        listener_limits.ListenerRuntime,
        std.mem.Allocator,
    ) anyerror!void;

    const RunTlsFn = *const fn (
        dns_resolve.Address,
        *query_mod.Dispatcher,
        []const u8,
        *lifecycle.Context,
        config.types.ListenerTLSConfig,
        listener_limits.ListenerRuntime,
        std.mem.Allocator,
    ) anyerror!void;

    const ListenerKind = enum {
        no_tls,
        tls,
        doh_stream,
    };

    const ListenerSpec = struct {
        protocol: []const u8,
        protocol_name: []const u8,
        kind: ListenerKind,
        run_no_tls: ?RunNoTlsFn = null,
        run_tls: ?RunTlsFn = null,
    };

    const listener_specs = [_]ListenerSpec{
        .{ .protocol = dns_transport.Protocol.tcp.toString(), .protocol_name = "TCP", .kind = .no_tls, .run_no_tls = tcp.run },
        .{ .protocol = dns_transport.Protocol.udp.toString(), .protocol_name = "UDP", .kind = .no_tls, .run_no_tls = udp.run },
        .{ .protocol = dns_transport.Protocol.dot.toString(), .protocol_name = "DoT", .kind = .tls, .run_tls = dot.run },
        .{ .protocol = dns_transport.Protocol.doh.toString(), .protocol_name = "DoH", .kind = .doh_stream },
        .{ .protocol = dns_transport.Protocol.doq.toString(), .protocol_name = "DoQ", .kind = .tls, .run_tls = doq.run },
    };

    const SpawnedRuntime = struct {
        protocol_name: []const u8,
        kind: ListenerKind,
        runtime: listener_limits.ListenerRuntime,
        run_no_tls: ?RunNoTlsFn = null,
        run_tls: ?RunTlsFn = null,
        tls_cfg: ?config.types.ListenerTLSConfig = null,
    };

    fn findListenerSpec(protocol: []const u8) ?ListenerSpec {
        for (listener_specs) |spec| {
            if (std.mem.eql(u8, spec.protocol, protocol)) return spec;
        }
        return null;
    }

    fn runtimeCountForListener(plan: Plan) usize {
        const lst = plan.listener;
        if (dns_transport.Protocol.fromConfigString(lst.protocol) != .doh) return 1;
        var count: usize = 0;
        if (plan.http.http1 or plan.http.http2) count += 1;
        if (plan.http.http3) count += 1;
        return count;
    }

    fn collectSpawnedRuntimes(out: *[2]SpawnedRuntime, plan: Plan) []const SpawnedRuntime {
        const lst = plan.listener;
        var count: usize = 0;
        if (dns_transport.Protocol.fromConfigString(lst.protocol) == .doh) {
            const tls_cfg = lst.tls.?;
            if (plan.http.http1 or plan.http.http2) {
                out[count] = .{
                    .protocol_name = "DoH",
                    .kind = .doh_stream,
                    .runtime = plan.runtime,
                    .tls_cfg = tls_cfg,
                };
                count += 1;
            }
            if (plan.http.http3) {
                var h3_tls_cfg = tls_cfg;
                h3_tls_cfg.min_version = "1.3";
                h3_tls_cfg.alpn_protocols = alpn.DOH3_ALPN[0..];
                out[count] = .{
                    .protocol_name = "DoH/3",
                    .kind = .tls,
                    .runtime = plan.h3_runtime orelse plan.runtime,
                    .run_tls = doh3.run,
                    .tls_cfg = h3_tls_cfg,
                };
                count += 1;
            }
            std.debug.assert(count != 0);
            return out[0..count];
        }

        const spec = findListenerSpec(lst.protocol).?;
        out[0] = .{
            .protocol_name = spec.protocol_name,
            .kind = spec.kind,
            .runtime = plan.runtime,
            .run_no_tls = spec.run_no_tls,
            .run_tls = spec.run_tls,
            .tls_cfg = lst.tls,
        };
        return out[0..1];
    }

    /// 统一非 TLS listener 启动包装：收敛错误日志与失败计数逻辑。
    fn runSafeNoTls(
        run_fn: RunNoTlsFn,
        protocol_name: []const u8,
        addr: dns_resolve.Address,
        dispatcher: *query_mod.Dispatcher,
        listener_name: []const u8,
        startup_sync: *StartupSync,
        stop: *stop_source.Source,
        runtime_core: listener_limits.ListenerRuntime,
        queries: *Capacity,
        connections: *Capacity,
        report_query_capacity: bool,
        allocator: std.mem.Allocator,
    ) void {
        defer startup_sync.release();

        var context = lifecycle.Context{ .startup_latch = &startup_sync.startup_latch, .stop_source = stop, .queries = queries, .connections = connections, .report_query_capacity = report_query_capacity };
        run_fn(addr, dispatcher, listener_name, &context, runtime_core, allocator) catch |err| {
            logger.err(SCOPE, "监听器运行失败: protocol={s} name={s} error={s}", .{ protocol_name, listener_name, @errorName(err) });
            startup_sync.startup_latch.markFailed();
            stop.stop();
            compat_signal.requestFailure();
        };
    }

    /// 统一 TLS listener 启动包装：收敛错误日志与失败计数逻辑。
    fn runSafeTls(
        kind: ListenerKind,
        run_fn: ?RunTlsFn,
        http: alpn.DohVersions,
        protocol_name: []const u8,
        addr: dns_resolve.Address,
        dispatcher: *query_mod.Dispatcher,
        listener_name: []const u8,
        startup_sync: *StartupSync,
        stop: *stop_source.Source,
        tls_cfg: config.types.ListenerTLSConfig,
        runtime_core: listener_limits.ListenerRuntime,
        queries: *Capacity,
        connections: *Capacity,
        report_query_capacity: bool,
        allocator: std.mem.Allocator,
    ) void {
        defer startup_sync.release();

        var context = lifecycle.Context{ .startup_latch = &startup_sync.startup_latch, .stop_source = stop, .queries = queries, .connections = connections, .report_query_capacity = report_query_capacity };
        const result = switch (kind) {
            .tls => run_fn.?(addr, dispatcher, listener_name, &context, tls_cfg, runtime_core, allocator),
            .doh_stream => doh.run(addr, dispatcher, listener_name, &context, tls_cfg, runtime_core, http, allocator),
            .no_tls => unreachable,
        };
        result catch |err| {
            logger.err(SCOPE, "监听器运行失败: protocol={s} name={s} error={s}", .{ protocol_name, listener_name, @errorName(err) });
            startup_sync.startup_latch.markFailed();
            stop.stop();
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
        for (plans) |plan| total_runtimes += runtimeCountForListener(plan);

        const capacities = try allocator.alloc(Admission, plans.len);
        errdefer allocator.free(capacities);
        for (plans, capacities) |plan, *capacity| capacity.* = .{ .queries = .{ .limit = plan.runtime.capacity }, .connections = .{ .limit = plan.runtime.capacity } };

        // 监听线程数量在启动前已知，直接按 runtime 数量预分配线程表。
        var threads = try std.ArrayList(std.Thread).initCapacity(allocator, total_runtimes);
        errdefer threads.deinit(allocator);

        const startup_sync = try StartupSync.create(allocator);

        // spawn 成功的线程会继续持有 startup_sync；若 init 中途失败，
        // 这里会先广播停止再 join 已启动线程，确保共享启动状态不会在子线程仍运行时被过早释放。
        errdefer {
            stopSpawnedThreads(stop, threads.items);
            startup_sync.release();
        }

        for (plans, capacities) |plan, *capacity| {
            const lst = plan.listener;
            const addr = plan.address;
            const listener_name = lst.name;
            var addr_buf: [dns_resolve.address_text_max_len]u8 = undefined;
            const addr_str = dns_resolve.formatAddress(&addr_buf, &addr) catch "<invalid-address>";
            var spawned_runtimes_buf: [2]SpawnedRuntime = undefined;
            const spawned_runtimes = collectSpawnedRuntimes(&spawned_runtimes_buf, plan);

            for (spawned_runtimes, 0..) |runtime_spec, runtime_index| {
                logger.info(SCOPE, "准备启动监听器: protocol={s} addr={s} name={s}", .{ runtime_spec.protocol_name, addr_str, listener_name });
                startup_sync.addRef();

                const thread = switch (runtime_spec.kind) {
                    .no_tls => runtime_threading.spawn(runSafeNoTls, .{ runtime_spec.run_no_tls.?, runtime_spec.protocol_name, addr, dispatcher, listener_name, startup_sync, stop, runtime_spec.runtime, &capacity.queries, &capacity.connections, runtime_index == 0, allocator }),
                    .tls, .doh_stream => runtime_threading.spawn(runSafeTls, .{ runtime_spec.kind, runtime_spec.run_tls, plan.http, runtime_spec.protocol_name, addr, dispatcher, listener_name, startup_sync, stop, runtime_spec.tls_cfg.?, runtime_spec.runtime, &capacity.queries, &capacity.connections, runtime_index == 0, allocator }),
                } catch |err| {
                    startup_sync.release();
                    return err;
                };
                threads.appendAssumeCapacity(thread);
            }
        }

        // 等待所有监听器启动完成
        logger.info(SCOPE, "等待监听器启动完成: total={d}", .{total_runtimes});
        startup_sync.startup_latch.waitForCount(total_runtimes, runtime_startup.DEFAULT_WAIT_TIMEOUT_MS) catch |err| {
            const ready = startup_sync.startup_latch.ready_count.load(.acquire);
            const failed = startup_sync.startup_latch.failed_count.load(.acquire);
            if (err == error.ListenerStartupFailed) {
                logger.err(SCOPE, "监听器启动失败: ready={d}/{d} failed={d}", .{ ready, total_runtimes, failed });
            } else if (err == error.ListenerStartupTimeout) {
                logger.err(SCOPE, "监听器启动超时: ready={d}/{d} timeout_ms={d}", .{ ready, total_runtimes, runtime_startup.DEFAULT_WAIT_TIMEOUT_MS });
            }
            return err;
        };

        logger.info(SCOPE, "所有监听器已启动完成", .{});

        return Manager{ .threads = threads, .capacities = capacities, .startup_sync = startup_sync, .stop = stop };
    }

    pub fn deinit(self: *Manager, allocator: std.mem.Allocator) void {
        // Manager 自身负责发出停止信号，避免调用方必须记住“先 requestStop 再 deinit”的隐式约定。
        compat_signal.requestStop();
        self.stop.stop();
        for (self.threads.items) |t| {
            t.join();
        }
        for (self.capacities) |*capacity| {
            std.debug.assert(capacity.queries.active.load(.acquire) == 0);
            std.debug.assert(capacity.connections.active.load(.acquire) == 0);
        }
        allocator.free(self.capacities);
        self.threads.deinit(allocator);
        self.startup_sync.release();
    }
};
