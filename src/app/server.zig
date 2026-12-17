// Orchestrates DNS proxy startup, background maintenance, and shutdown.
const std = @import("std");
const config = @import("../config/mod.zig");
const logger = @import("../observability/logger.zig");
const metrics_lib = @import("../observability/metrics.zig");
const platform = @import("../platform/mod.zig");
const upstream = @import("../upstream/mod.zig");
const query_mod = @import("../query/mod.zig");
const listener = @import("../ingress/manager.zig");
const metrics_http = @import("../ingress/metrics_http/listener.zig");
const rules = @import("../rules/mod.zig");
const runtime_startup = @import("../runtime/startup_latch.zig");
const runtime_limits = @import("../runtime/limits.zig");
const stop_source = @import("../runtime/stop_source.zig");
const runtime_threading = @import("../runtime/threading.zig");
const metrics_registry = @import("../observability/metrics_registry.zig");
const cache_runtime = @import("cache_runtime.zig");
const log_settings_mod = @import("log_settings.zig");
const metrics_sources = @import("metrics_sources.zig");
const resource_runtime = @import("resource_runtime.zig");
const upstream_factory = @import("upstream_factory.zig");

const SCOPE = "app.server";
fn deinitUpstreamMap(
    allocator: std.mem.Allocator,
    upstream_map: *std.StringHashMap(upstream.Upstream),
    bootstrap_name: []const u8,
) void {
    // Phase 1: destroy groups while member servers remain alive.
    var group_it = upstream_map.iterator();
    while (group_it.next()) |entry| {
        if (entry.value_ptr.* == .group) entry.value_ptr.*.deinit(allocator);
    }
    // Phase 2: destroy non-bootstrap servers while bootstrap_server remains alive for SOCKS5 resolvers.
    var server_it = upstream_map.iterator();
    while (server_it.next()) |entry| {
        if (entry.value_ptr.* == .server and !std.mem.eql(u8, entry.key_ptr.*, bootstrap_name)) {
            entry.value_ptr.*.deinit(allocator);
        }
    }
    // Phase 3: destroy bootstrap_server last, then release the map.
    if (upstream_map.getPtr(bootstrap_name)) |boot| {
        if (boot.* == .server) boot.*.deinit(allocator);
    }
    upstream_map.deinit();
}

pub fn start(io: std.Io, allocator: std.mem.Allocator, config_path: []const u8) !void {
    // 1. Load and validate configuration before initializing the logger so config errors
    // do not create log files and always report structured console diagnostics.
    var parsed_cfg = config.loader.load(io, allocator, config_path) catch |err| {
        return err;
    };
    defer parsed_cfg.deinit();

    try config.validator.validate(&parsed_cfg.value, allocator);

    // 2. Initialize logging, platform networking, and graceful shutdown signals.
    const log_settings = try log_settings_mod.resolveLogSettings(parsed_cfg.value.global);

    if (log_settings.enabled) {
        try logger.init(io, allocator, log_settings.level, log_settings.output, log_settings.rotate);
    }
    defer logger.deinit();

    try platform.compat.winsock.init();
    defer platform.compat.winsock.deinit();

    try platform.compat.signal.init();
    defer platform.compat.signal.deinit();

    logger.info(SCOPE, "服务启动中", .{});
    if (log_settings.enabled) {
        logger.debug(SCOPE, "日志配置: level={s} output={s}", .{ @tagName(log_settings.level), if (log_settings.output) |o| o else "console" });
    }

    // 3. Enter runtime initialization and service loop.
    logger.info(SCOPE, "配置验证通过", .{});

    try runService(io, allocator, parsed_cfg.value);
    if (platform.compat.signal.hasFailure()) return error.RuntimeFailed;
}

fn runStopRelay(stop: *stop_source.Source, fd: platform.compat.socket.socket_t) void {
    stop_source.runSignalRelay(stop, fd) catch |err| {
        logger.err(SCOPE, "停止通知等待失败: error={s}", .{@errorName(err)});
        platform.compat.signal.requestFailure();
        stop.stop();
    };
}

fn runService(io: std.Io, allocator: std.mem.Allocator, cfg: config.types.Config) !void {
    var process_stop: stop_source.Source = .{};
    defer process_stop.deinit();
    const stop_fd = platform.compat.signal.stopWakeupFd() orelse return error.SignalNotInitialized;
    const stop_relay = try runtime_threading.spawn(runStopRelay, .{ &process_stop, stop_fd });
    defer {
        platform.compat.signal.requestStop();
        stop_relay.join();
    }

    var metrics_collector: ?*metrics_lib.MetricsCollector = null;
    if (cfg.global) |g| {
        if (g.metrics != null) {
            const collector = try metrics_lib.MetricsCollector.init(io, allocator, cfg.listeners, cfg.rules, cfg.upstreams);
            metrics_collector = collector;
            metrics_registry.attachMetricsCollector(collector);
            logger.info(SCOPE, "Metrics collector 已初始化", .{});
        }
    }
    defer if (metrics_collector) |collector| {
        metrics_registry.clearMetricsCollector(collector);
        collector.deinit();
    };

    const bootstrap_upstream_idx = if (cfg.bootstrap_upstream) |name|
        upstream_factory.findDirectServerIndexByName(&cfg, name) orelse {
            logger.err(SCOPE, "bootstrap_upstream 必须引用不使用 proxy 的 upstream.server: name={s}", .{name});
            return error.InvalidBootstrapUpstream;
        }
    else
        upstream_factory.findFirstDirectServerIndex(&cfg) orelse {
            logger.err(SCOPE, "缺少 bootstrap 上游: 需要至少一个不使用 proxy 的 upstream.server", .{});
            return error.NoDirectServerUpstream;
        };
    const bootstrap_server_cfg = cfg.upstreams[bootstrap_upstream_idx].server;

    const default_upstream_name = cfg.default_upstream orelse bootstrap_server_cfg.name;
    if (cfg.default_upstream) |name| {
        logger.info(SCOPE, "配置指定默认上游: name={s}", .{name});
    } else {
        logger.info(SCOPE, "未配置 default_upstream，沿用 bootstrap 上游作为默认上游: name={s}", .{default_upstream_name});
    }

    if (cfg.bootstrap_upstream) |name| {
        logger.info(SCOPE, "配置指定 bootstrap 上游: name={s}", .{name});
    } else {
        logger.info(SCOPE, "未配置 bootstrap_upstream，使用第一个直连 server: name={s}", .{bootstrap_server_cfg.name});
    }

    // 4. Build upstream map (bootstrap server -> remaining servers -> groups).
    logger.info(SCOPE, "开始构建上游映射表", .{});
    var upstream_map = std.StringHashMap(upstream.Upstream).init(allocator);
    defer {
        if (metrics_collector) |collector| collector.clearUpstreamSources();
        deinitUpstreamMap(allocator, &upstream_map, bootstrap_server_cfg.name);
    }

    // Initialize bootstrap server first so proxied upstreams can borrow its address resolver.
    const bootstrap_server = blk: {
        const serv = try upstream_factory.initServerUpstream(
            io,
            allocator,
            bootstrap_server_cfg.name,
            bootstrap_server_cfg.protocol,
            bootstrap_server_cfg.address,
            bootstrap_server_cfg.port,
            bootstrap_server_cfg.tls,
            bootstrap_server_cfg.proxy,
            bootstrap_server_cfg.timeout,
            bootstrap_server_cfg.query_concurrency,
            null,
            &process_stop,
        );
        errdefer {
            serv.deinit();
            allocator.destroy(serv);
        }
        try upstream_map.put(bootstrap_server_cfg.name, .{ .server = serv });
        if (metrics_collector) |collector| {
            try collector.attachUpstream(serv, metrics_sources.snapshotUpstreamMetrics);
        }
        break :blk serv;
    };
    logger.info(SCOPE, "bootstrap 上游已初始化: name={s} protocol={s} addr={s}:{d}", .{ bootstrap_server_cfg.name, bootstrap_server_cfg.protocol, bootstrap_server_cfg.address, bootstrap_server_cfg.port });

    const bootstrap_proxy_resolver = bootstrap_server.resolver.proxyAddressResolver();

    // Pass 1: instantiate all non-bootstrap servers.
    for (cfg.upstreams, 0..) |up_cfg, up_idx| {
        if (platform.compat.signal.shouldStop()) return error.Interrupted;
        if (up_idx == bootstrap_upstream_idx) continue;

        if (up_cfg != .server) continue;
        const s = up_cfg.server;
        const name = s.name;

        const serv = try upstream_factory.initServerUpstream(
            io,
            allocator,
            name,
            s.protocol,
            s.address,
            s.port,
            s.tls,
            s.proxy,
            s.timeout,
            s.query_concurrency,
            bootstrap_proxy_resolver,
            &process_stop,
        );
        errdefer {
            serv.deinit();
            allocator.destroy(serv);
        }
        try upstream_map.put(name, .{ .server = serv });
        if (metrics_collector) |collector| {
            try collector.attachUpstream(serv, metrics_sources.snapshotUpstreamMetrics);
        }
        logger.info(SCOPE, "server 上游已初始化: name={s} protocol={s} addr={s}:{d}", .{ name, s.protocol, s.address, s.port });
    }

    // Pass 2: instantiate groups referencing initialized servers.
    logger.debug(SCOPE, "开始构建 group", .{});
    for (cfg.upstreams) |up_cfg| {
        if (platform.compat.signal.shouldStop()) return error.Interrupted;
        if (up_cfg != .group) continue;

        const g_cfg = up_cfg.group;
        const strat = try upstream.Strategy.fromString(g_cfg.strategy);

        const member_instances = try allocator.alloc(upstream.Upstream, g_cfg.members.len);
        defer allocator.free(member_instances);

        for (g_cfg.members, 0..) |m_name, i| {
            member_instances[i] = upstream_map.get(m_name) orelse {
                logger.err(SCOPE, "group 成员上游不存在: group={s} member={s}", .{ g_cfg.name, m_name });
                return error.UpstreamMemberNotFound;
            };
            if (member_instances[i] != .server) {
                logger.err(SCOPE, "group 成员必须是 server: group={s} member={s}", .{ g_cfg.name, m_name });
                return error.NestedGroupUnsupported;
            }
        }

        if (logger.wouldLog(.debug)) {
            var members_buf = try std.ArrayList(u8).initCapacity(allocator, 0);
            defer members_buf.deinit(allocator);
            for (g_cfg.members, 0..) |m_name, i| {
                if (i > 0) try members_buf.appendSlice(allocator, ", ");
                try members_buf.appendSlice(allocator, m_name);
            }
            logger.debug(SCOPE, "group 开始映射成员: name={s} members=[{s}]", .{ g_cfg.name, members_buf.items });
        }

        const grp = try allocator.create(upstream.Group);
        errdefer allocator.destroy(grp);
        grp.* = try upstream.Group.init(io, g_cfg.name, allocator, member_instances, strat);
        errdefer grp.deinit();
        try upstream_map.put(g_cfg.name, .{ .group = grp });
        if (metrics_collector) |collector| {
            try collector.attachUpstreamGroup(grp, metrics_sources.snapshotUpstreamGroupMetrics);
        }
        logger.info(SCOPE, "group 已初始化: name={s} strategy={s} members={d}", .{ g_cfg.name, g_cfg.strategy, g_cfg.members.len });
    }

    // 5. 确定默认上游。default upstream 属于规则/query 层，可引用 server 或 group；
    // bootstrap upstream 属于传输自举层，只允许直连 server。
    logger.info(SCOPE, "确定默认上游", .{});
    const default_up: upstream.Upstream = upstream_map.get(default_upstream_name) orelse {
        logger.err(SCOPE, "默认上游不存在: name={s}", .{default_upstream_name});
        return error.UpstreamNotFound;
    };
    logger.info(SCOPE, "默认上游已选择: name={s}", .{default_upstream_name});

    var resource_runtime_state = try resource_runtime.ResourceRuntime.init(io, allocator, cfg.resources, bootstrap_proxy_resolver, metrics_collector);
    defer resource_runtime_state.deinit();
    const resource_mgr = resource_runtime_state.manager;

    // 7. 初始化规则引擎
    var rules_engine: ?rules.RuleEngine = null;
    if (cfg.rules.len > 0) {
        logger.info(SCOPE, "初始化规则引擎: rules={d}", .{cfg.rules.len});
        rules_engine = try rules.RuleEngine.init(cfg.rules, resource_mgr, allocator);

        // 输出规则摘要
        for (cfg.rules, 0..) |rule, i| {
            const has_request = if (rule.request) |_| "请求" else "";
            const has_response = if (rule.response) |_| "响应" else "";
            logger.info(SCOPE, "规则摘要: index={d} name={s} phases=[{s}{s}]", .{ i + 1, rule.name, has_request, has_response });
        }
    } else {
        logger.info(SCOPE, "未配置规则: 使用默认上游", .{});
    }
    defer if (rules_engine) |*engine| {
        engine.deinit();
    };

    // 7.5 初始化全局缓存系统
    var caches = try cache_runtime.CacheRuntime.init(allocator, cfg.global, metrics_collector);
    defer caches.deinit();

    const refresh_capacity = runtime_limits.refreshQueueCapacity(caches.refresh_concurrency);
    const packet_variation = rules.request_variation.compile(cfg.rules);
    if (caches.packet != null) {
        logger.info(SCOPE, "Packet Cache key plan: listener=true source={any} query_variant=true", .{packet_variation.vary_by_source});
    }

    var dispatcher = query_mod.Dispatcher{
        .upstream = default_up,
        .upstream_map = &upstream_map,
        .rules_engine = if (rules_engine) |*engine| engine else null,
        .packet_variation = packet_variation,
        .packet_cache = caches.packet,
        .response_cache = caches.response,
        .refresh_queue = try query_mod.RefreshQueue.init(io, allocator, refresh_capacity, caches.refresh_concurrency),
        .allocator = allocator,
    };
    if (metrics_collector) |collector| {
        collector.attachRefreshSource(&dispatcher.refresh_queue, metrics_sources.snapshotRefreshMetrics);
    }
    defer {
        if (metrics_collector) |collector| collector.detachRefreshSource();
        dispatcher.refresh_queue.deinit();
    }

    // 8. 启动 Listener 管理器
    logger.info(SCOPE, "启动监听器管理器: listeners={d}", .{cfg.listeners.len});
    const listener_plans = try @import("listener_plan.zig").create(allocator, cfg.listeners);
    defer allocator.free(listener_plans);
    var lst_manager = try listener.Manager.init(allocator, listener_plans, &dispatcher, &process_stop);
    defer lst_manager.deinit(allocator);

    var metrics_startup_latch: ?runtime_startup.StartupLatch = null;
    defer if (metrics_startup_latch) |*latch| latch.deinit();

    var metrics_thread: ?std.Thread = null;
    if (metrics_collector) |collector| {
        if (cfg.global) |g| {
            if (g.metrics) |metrics_cfg| {
                const metrics_addr = try platform.compat.dns_resolve.parseIpLiteral(metrics_cfg.address, metrics_cfg.port);
                metrics_startup_latch = try runtime_startup.StartupLatch.init();
                const startup_latch = &metrics_startup_latch.?;
                metrics_thread = try runtime_threading.spawn(metrics_http.runSafeWithStartupLatch, .{ metrics_addr, collector, startup_latch, allocator });
                startup_latch.waitForCount(1, runtime_startup.DEFAULT_WAIT_TIMEOUT_MS) catch |err| {
                    const ready = startup_latch.ready_count.load(.acquire);
                    const failed = startup_latch.failed_count.load(.acquire);
                    logger.err(SCOPE, "Metrics HTTP 管理端口启动失败: ready={d}/1 failed={d} error={s}", .{ ready, failed, @errorName(err) });
                    platform.compat.signal.requestStop();
                    if (metrics_thread) |thread| {
                        thread.join();
                        metrics_thread = null;
                    }
                    return err;
                };
                logger.info(SCOPE, "Metrics HTTP 管理端口已启动: addr={s}:{d}", .{ metrics_cfg.address, metrics_cfg.port });
            }
        }
    }
    defer if (metrics_thread) |thread| {
        platform.compat.signal.requestStop();
        thread.join();
    };

    logger.info(SCOPE, "服务已启动", .{});

    // 9. 主循环
    logger.debug(SCOPE, "进入主事件循环", .{});
    var exit_reason: []const u8 = "signal.stop_requested";
    while (!platform.compat.signal.shouldStop()) {
        // 处理 DNS 缓存刷新队列（stale/prefetch）
        if (caches.refresh_concurrency != 0) {
            query_mod.processRefreshQueue(&dispatcher);
        }

        if (platform.compat.signal.shouldStop()) {
            exit_reason = "signal.stop_requested";
            break;
        }
        if (dispatcher.refresh_queue.hasRunnable()) continue;

        switch (dispatcher.refresh_queue.wait(-1)) {
            .queue_ready, .timeout => {},
            .stop_requested => {
                exit_reason = "refresh_queue.stop_requested";
                break;
            },
            .poll_failed => return error.RefreshQueuePollFailed,
        }
    }

    logger.info(SCOPE, "服务主循环退出: reason={s}", .{exit_reason});
    logger.info(SCOPE, "开始优雅关闭服务", .{});
}
