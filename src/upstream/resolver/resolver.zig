// upstream/resolver/resolver.zig
// Protocol-aware DNS resolver supporting multiple transport protocols

const std = @import("std");
const compat_atomic = @import("../../platform/mod.zig").compat.atomic;
const logger = @import("../../observability/logger.zig");
const platform = @import("../../platform/mod.zig");
const dns_packet = @import("../../wire/dns/mod.zig");
const dns_transport = @import("../../wire/mod.zig").dns_transport;
const protocols = @import("../../outbound/dns_client/protocol.zig");
const async_driver = @import("../../outbound/dns_client/async_driver.zig");
const request_tracker = @import("../../outbound/dns_client/async_request_tracker.zig");
const socks5 = @import("../../transport/socks5/mod.zig");

const compat_time = platform.compat.time;
const upstream_async = @import("../async_operation.zig");
const resolver_metrics = @import("metrics.zig");
const circuit = @import("circuit.zig");
const init_config = @import("init_config.zig");
const lane_budget = @import("lane_budget.zig");
const proxy_address_resolver = @import("proxy_address_resolver.zig");
const protocol_config_owner = @import("protocol_config_owner.zig");
const runtime_event_loop_lifecycle = @import("runtime_event_loop_lifecycle.zig");
const runtime_lane = @import("runtime_lane.zig");
const runtime_lifecycle = @import("runtime_lifecycle.zig");
const response_utils = @import("response.zig");
const resolver_snapshot = @import("snapshot.zig");

const SCOPE = "upstream.resolver";
const DURATION_BUCKET_COUNT: usize = resolver_metrics.DURATION_BUCKET_COUNT;
const RCODE_BUCKET_COUNT: usize = resolver_metrics.RCODE_BUCKET_COUNT;
const initAtomicArray = resolver_metrics.initAtomicArray;
const observeDurationHistogram = @import("../../observability/metrics_atomic.zig").observeDurationHistogram;
const rcodeBucketIndex = resolver_metrics.rcodeBucketIndex;
const updateEwmaLatency = resolver_metrics.updateEwmaLatency;
const decayPenalty = resolver_metrics.decayPenalty;
const classifyTransportFailure = resolver_metrics.classifyTransportFailure;
const RuntimeLane = runtime_lane.RuntimeLane;

pub const CIRCUIT_FAILURE_THRESHOLD: u32 = 64;
pub const CIRCUIT_OPEN_MS: u64 = 1000;
pub const CIRCUIT_HALF_OPEN_MAX_INFLIGHT: u32 = 1;
const CIRCUIT_OPEN_NS: u64 = CIRCUIT_OPEN_MS * std.time.ns_per_ms;
pub const CircuitState = resolver_metrics.CircuitState;
pub const MetricsSnapshot = resolver_metrics.MetricsSnapshot;
pub const OwnedQueryResponse = response_utils.OwnedQueryResponse;

pub const STREAM_PIPELINE_DEPTH = @import("../../outbound/dns_client/dns_stream/framed_dns.zig").STREAM_PIPELINE_DEPTH;

/// Borrowed resolved configuration; init clones strings before the plan can be released.
pub const Plan = struct {
    config: init_config.DerivedConfig,
    capacity: usize,
    drivers: usize,
    fallback_h1_drivers: usize = 0,
    workers: usize,
};

var async_token_counter: compat_atomic.Value(async_driver.QueryToken) = compat_atomic.Value(async_driver.QueryToken).init(1);

/// ProtocolResolver only owns protocol-agnostic coordination:
/// - budget / circuit / metrics / timeout
/// - owner lane selection for protocol drivers
/// - lifecycle glue between dispatcher/upstream_async and protocol drivers
///
/// It does not directly drive runtime transport fds anymore.
pub const ProtocolResolver = struct {
    name: []const u8,
    allocator: std.mem.Allocator,
    io: std.Io = std.Options.debug_io,
    protocol_config: protocols.ProtocolConfig = .{ .protocol = .udp, .address = "", .port = 0 },
    protocol_config_owned: bool = false,
    async_drivers: ?[]async_driver.AsyncDriver = null,
    owns_async_drivers: bool = false,
    async_rr_index: std.atomic.Value(usize) = std.atomic.Value(usize).init(0),
    runtime_lanes: []RuntimeLane = &.{},
    runtime_storage: ?*runtime_lane.Storage = null,
    runtime_udp: ?*@import("../../outbound/dns_client/udp/state.zig").Storage = null,
    runtime_objects: ?*@import("../../outbound/dns_client/request_objects.zig").Storage = null,
    runtime_requests: ?*request_tracker.Records(request_tracker.Record).Storage = null,
    runtime_negotiations: ?*@import("../../outbound/dns_client/doh/auto/requests.zig").Requests.Storage = null,
    runtime_lanes_init_mutex: std.Io.Mutex = .init,
    runtime_event_loop_mutex: std.Io.Mutex = .init,
    runtime_event_loop_threads: []std.Thread = &.{},
    runtime_controls: []@import("runtime_control.zig").Control = &.{},
    runtime_owner_storage: ?*@import("socket_owner.zig").Owner.Storage = null,
    runtime_wait: @import("../../runtime/wait_metrics.zig").WaitMetrics = .{},
    runtime_start: @import("runtime_event_loop.zig").Startup = .{},
    /// Bind before first use; borrow through deinit, including cold runtime restarts.
    /// Null leaves shutdown to the caller.
    process_stop: ?*@import("../../runtime/stop_source.zig").Source = null,
    runtime_event_loop_stop: std.atomic.Value(bool) = std.atomic.Value(bool).init(false),
    /// Published only after drivers, lanes and owner startup are committed.
    runtime_ready: std.atomic.Value(bool) = std.atomic.Value(bool).init(false),
    resolver_inflight_count: std.atomic.Value(usize) = std.atomic.Value(usize).init(0),
    query_limit: usize,
    runtime_generation: compat_atomic.Value(u64) = compat_atomic.Value(u64).init(0),
    runtime_last_used_ns: compat_atomic.Value(u64) = compat_atomic.Value(u64).init(0),
    runtime_warm_total: compat_atomic.Value(u64) = compat_atomic.Value(u64).init(0),
    runtime_create_fail_total: compat_atomic.Value(u64) = compat_atomic.Value(u64).init(0),
    runtime_pressure_count: compat_atomic.Value(u64) = compat_atomic.Value(u64).init(0),
    configured_driver_count: usize = 0,
    fallback_h1_drivers: usize = 0,
    workers: usize,
    runtime_gate: @import("../../runtime/lifetime_gate.zig").LifetimeGate = .{},
    runtime_shutdown: std.atomic.Value(bool) = .init(false),
    transport_budget_rejected_total: compat_atomic.Value(u64) = compat_atomic.Value(u64).init(0),
    circuit_consecutive_failures: std.atomic.Value(u32) = std.atomic.Value(u32).init(0),
    circuit_open_until_ns: compat_atomic.Value(u64) = compat_atomic.Value(u64).init(0),
    circuit_half_open_inflight: std.atomic.Value(u32) = std.atomic.Value(u32).init(0),
    circuit_open_total: compat_atomic.Value(u64) = compat_atomic.Value(u64).init(0),
    circuit_rejected_total: compat_atomic.Value(u64) = compat_atomic.Value(u64).init(0),
    circuit_half_open_probe_success_total: compat_atomic.Value(u64) = compat_atomic.Value(u64).init(0),
    circuit_half_open_probe_failure_total: compat_atomic.Value(u64) = compat_atomic.Value(u64).init(0),
    upstream_overload_total: compat_atomic.Value(u64) = compat_atomic.Value(u64).init(0),
    protocol_type: dns_transport.Protocol,
    display_protocol_type: dns_transport.Protocol = .udp,
    timeout_ms: u32 = init_config.DEFAULT_REQUEST_TIMEOUT_MS,
    requests_total: compat_atomic.Value(u64) = compat_atomic.Value(u64).init(0),
    responses_by_rcode: [RCODE_BUCKET_COUNT]compat_atomic.Value(u64) = initAtomicArray(RCODE_BUCKET_COUNT),
    request_duration_counts: [DURATION_BUCKET_COUNT]compat_atomic.Value(u64) = initAtomicArray(DURATION_BUCKET_COUNT),
    request_duration_sum_ns: compat_atomic.Value(u64) = compat_atomic.Value(u64).init(0),
    request_duration_count: compat_atomic.Value(u64) = compat_atomic.Value(u64).init(0),
    lane_queue_wait_counts: [DURATION_BUCKET_COUNT]compat_atomic.Value(u64) = initAtomicArray(DURATION_BUCKET_COUNT),
    lane_queue_wait_sum_ns: compat_atomic.Value(u64) = compat_atomic.Value(u64).init(0),
    lane_queue_wait_count: compat_atomic.Value(u64) = compat_atomic.Value(u64).init(0),
    lane_completion_latency_counts: [DURATION_BUCKET_COUNT]compat_atomic.Value(u64) = initAtomicArray(DURATION_BUCKET_COUNT),
    lane_completion_latency_sum_ns: compat_atomic.Value(u64) = compat_atomic.Value(u64).init(0),
    lane_completion_latency_count: compat_atomic.Value(u64) = compat_atomic.Value(u64).init(0),
    success_total: compat_atomic.Value(u64) = compat_atomic.Value(u64).init(0),
    failures_total: compat_atomic.Value(u64) = compat_atomic.Value(u64).init(0),
    timeout_total: compat_atomic.Value(u64) = compat_atomic.Value(u64).init(0),
    canceled_total: compat_atomic.Value(u64) = compat_atomic.Value(u64).init(0),
    fd_quota_exceeded_total: compat_atomic.Value(u64) = compat_atomic.Value(u64).init(0),
    system_fd_quota_exceeded_total: compat_atomic.Value(u64) = compat_atomic.Value(u64).init(0),
    socket_buffer_exhausted_total: compat_atomic.Value(u64) = compat_atomic.Value(u64).init(0),
    allocator_out_of_memory_total: compat_atomic.Value(u64) = compat_atomic.Value(u64).init(0),
    other_error_total: compat_atomic.Value(u64) = compat_atomic.Value(u64).init(0),
    latency_ewma_x1024: compat_atomic.Value(u64) = compat_atomic.Value(u64).init(0),
    penalty_ms: compat_atomic.Value(u64) = compat_atomic.Value(u64).init(0),

    /// Borrows name through deinit, clones the plan config, and leaves runtime startup to ensureRuntime.
    pub fn init(
        io: std.Io,
        name: []const u8,
        allocator: std.mem.Allocator,
        plan: Plan,
    ) !ProtocolResolver {
        const derived = plan.config;
        const protocol_type = derived.protocol_type;
        const display_protocol_type = derived.display_protocol_type;

        const query_limit = plan.capacity;
        var proto_config = try protocol_config_owner.clone(allocator, derived.protocol_config);
        errdefer protocol_config_owner.free(allocator, &proto_config);

        logger.info(
            SCOPE,
            "上游 transport 已配置: name={s} protocol={s} query_limit={d}",
            .{ name, display_protocol_type.toString(), query_limit },
        );

        logger.info(SCOPE, "上游解析器已初始化: name={s} protocol={s} address={s}:{d}", .{
            name,
            display_protocol_type.toString(),
            proto_config.address,
            proto_config.port,
        });

        return .{
            .name = name,
            .allocator = allocator,
            .io = io,
            .protocol_config = proto_config,
            .protocol_config_owned = true,
            .query_limit = query_limit,
            .configured_driver_count = plan.drivers,
            .fallback_h1_drivers = plan.fallback_h1_drivers,
            .workers = plan.workers,
            .protocol_type = protocol_type,
            .display_protocol_type = display_protocol_type,
            .timeout_ms = proto_config.timeout_ms,
        };
    }

    pub fn displayProtocolString(self: *const ProtocolResolver) []const u8 {
        return self.display_protocol_type.toString();
    }

    pub fn nextAsyncQueryToken() async_driver.QueryToken {
        return async_token_counter.fetchAdd(1, .monotonic);
    }

    pub fn proxyAddressResolver(self: *ProtocolResolver) socks5.ProxyAddressResolver {
        return proxy_address_resolver.proxyAddressResolver(ProtocolResolver, self);
    }

    /// Lifecycle thread only: blocks until owners and retained uses finish.
    /// Must not run inside a completion callback or while holding an AsyncQuery.
    pub fn deinit(self: *ProtocolResolver) void {
        runtime_lifecycle.release(ProtocolResolver, self);
        if (self.protocol_config_owned) {
            protocol_config_owner.free(self.allocator, &self.protocol_config);
            self.protocol_config_owned = false;
        }
    }

    pub fn ensureRuntimeEventLoop(self: *ProtocolResolver) !void {
        return runtime_event_loop_lifecycle.ensure(ProtocolResolver, self);
    }

    pub fn ensureRuntime(self: *ProtocolResolver) !void {
        return runtime_lifecycle.ensureRuntime(ProtocolResolver, self);
    }

    fn beginRuntimeUse(self: *ProtocolResolver) !void {
        return runtime_lifecycle.beginUse(ProtocolResolver, self);
    }

    pub fn endRuntimeUse(self: *ProtocolResolver) void {
        runtime_lifecycle.endUse(ProtocolResolver, self);
    }

    pub fn tryEnterCircuit(self: *ProtocolResolver, now_ns: u64) !bool {
        return circuit.tryEnter(
            &self.circuit_open_until_ns,
            &self.circuit_half_open_inflight,
            &self.circuit_rejected_total,
            CIRCUIT_HALF_OPEN_MAX_INFLIGHT,
            now_ns,
        );
    }

    pub fn rollbackCircuitProbe(self: *ProtocolResolver, entered_half_open_probe: bool) void {
        circuit.rollbackProbe(&self.circuit_half_open_inflight, entered_half_open_probe);
    }

    fn circuitState(self: *const ProtocolResolver) CircuitState {
        return circuit.state(&self.circuit_open_until_ns, &self.circuit_half_open_inflight, compat_time.monotonicNs());
    }

    fn noteCircuitSuccess(self: *ProtocolResolver, entered_half_open_probe: bool) void {
        circuit.noteSuccess(
            &self.circuit_consecutive_failures,
            &self.circuit_open_until_ns,
            &self.circuit_half_open_inflight,
            &self.circuit_half_open_probe_success_total,
            entered_half_open_probe,
        );
    }

    fn noteCircuitFailure(self: *ProtocolResolver, entered_half_open_probe: bool) void {
        circuit.noteFailure(
            &self.circuit_consecutive_failures,
            &self.circuit_open_until_ns,
            &self.circuit_half_open_inflight,
            &self.circuit_open_total,
            &self.circuit_half_open_probe_failure_total,
            CIRCUIT_FAILURE_THRESHOLD,
            compat_time.monotonicNs() + CIRCUIT_OPEN_NS,
            entered_half_open_probe,
        );
    }

    fn noteFailure(self: *ProtocolResolver, request_id: []const u8, duration_ns: u64, err: anyerror, entered_half_open_probe: bool, remote_failure: bool) void {
        if (err == error.Canceled or err == error.Stopping or err == error.Interrupted) {
            _ = self.canceled_total.fetchAdd(1, .monotonic);
            self.rollbackCircuitProbe(entered_half_open_probe);
            return;
        }
        const latency_ms = duration_ns / std.time.ns_per_ms;
        const failure_class = classifyTransportFailure(err);
        _ = self.failures_total.fetchAdd(1, .monotonic);
        switch (failure_class) {
            .timeout => _ = self.timeout_total.fetchAdd(1, .monotonic),
            .fd_quota_exceeded => _ = self.fd_quota_exceeded_total.fetchAdd(1, .monotonic),
            .system_fd_quota_exceeded => _ = self.system_fd_quota_exceeded_total.fetchAdd(1, .monotonic),
            .socket_buffer_exhausted => _ = self.socket_buffer_exhausted_total.fetchAdd(1, .monotonic),
            .allocator_out_of_memory => _ = self.allocator_out_of_memory_total.fetchAdd(1, .monotonic),
            .upstream_overload => {
                _ = self.upstream_overload_total.fetchAdd(1, .monotonic);
            },
            .other_error => _ = self.other_error_total.fetchAdd(1, .monotonic),
        }
        if (remote_failure) {
            self.noteCircuitFailure(entered_half_open_probe);
            const avg_ms = (self.latency_ewma_x1024.load(.acquire) -| 1) / 1024;
            _ = self.penalty_ms.fetchAdd(@max(latency_ms, avg_ms * 2), .acq_rel);
        } else self.rollbackCircuitProbe(entered_half_open_probe);
        logger.warnWithId(
            SCOPE,
            request_id,
            "上游传输失败: upstream={s} protocol={s} reason={s} error={s} inflight={d} target={d} connection_pool={d} circuit={s}",
            .{
                self.name,
                self.displayProtocolString(),
                failure_class.asReason(),
                @errorName(err),
                self.currentResolverInflight(),
                self.query_limit,
                if (self.async_drivers) |drivers| drivers.len else 0,
                @tagName(self.circuitState()),
            },
        );
    }

    fn noteAdmissionFailure(self: *ProtocolResolver, start_ns: u64, entered_half_open_probe: bool) void {
        const duration_ns = compat_time.monotonicNs() -| start_ns;
        observeDurationHistogram(&self.request_duration_counts, duration_ns);
        _ = self.request_duration_sum_ns.fetchAdd(duration_ns, .monotonic);
        _ = self.request_duration_count.fetchAdd(1, .monotonic);
        self.rollbackCircuitProbe(entered_half_open_probe);
    }

    pub fn noteQueryFinished(self: *ProtocolResolver) void {
        _ = self.resolver_inflight_count.fetchSub(1, .acq_rel);
    }

    pub fn tryReserveQuery(self: *ProtocolResolver) bool {
        return @import("../../runtime/capacity.zig").tryAcquireCount(&self.resolver_inflight_count, self.query_limit);
    }

    pub fn noteRuntimePressure(self: *ProtocolResolver) void {
        _ = self.runtime_pressure_count.fetchAdd(1, .monotonic);
    }

    fn currentResolverInflight(self: *const ProtocolResolver) usize {
        return self.resolver_inflight_count.load(.acquire);
    }

    pub fn snapshotMetrics(self: *ProtocolResolver) MetricsSnapshot {
        self.runtime_lanes_init_mutex.lockUncancelable(std.Options.debug_io);
        defer self.runtime_lanes_init_mutex.unlock(std.Options.debug_io);
        return resolver_snapshot.snapshot(self);
    }

    pub fn publishCompletionMetrics(context: *anyopaque, batch: *resolver_metrics.CompletionBatch) void {
        const self: *ProtocolResolver = @ptrCast(@alignCast(context));
        batch.duration.publish(&self.request_duration_counts, &self.request_duration_sum_ns, &self.request_duration_count);
        batch.queue_wait.publish(&self.lane_queue_wait_counts, &self.lane_queue_wait_sum_ns, &self.lane_queue_wait_count);
        batch.completion_latency.publish(&self.lane_completion_latency_counts, &self.lane_completion_latency_sum_ns, &self.lane_completion_latency_count);
        if (batch.successes != 0) _ = self.success_total.fetchAdd(batch.successes, .monotonic);
        for (batch.rcodes, &self.responses_by_rcode) |local, *shared| {
            if (local != 0) _ = shared.fetchAdd(local, .monotonic);
        }
        batch.* = .{};
    }

    const RuntimeAsyncContext = struct {
        resolver: *ProtocolResolver,
        lane: *RuntimeLane,
        completion_ctx: *anyopaque,
        completion_fn: upstream_async.CompletionFn,
        generation: u64,
        request_id: [8]u8,
        started_ns: u64,
        enqueued_ns: u64,
        driver_started_ns: u64 = 0,
        entered_half_open_probe: bool,
        response_expectation: dns_packet.response_validation.QueryExpectation,

        pub fn queued(ctx: *anyopaque, now_ns: u64) void {
            const self: *RuntimeAsyncContext = @ptrCast(@alignCast(ctx));
            self.enqueued_ns = now_ns;
        }

        pub fn driverStarted(ctx: *anyopaque, now_ns: u64) void {
            const self: *RuntimeAsyncContext = @ptrCast(@alignCast(ctx));
            self.driver_started_ns = now_ns;
            self.lane.completion_batch.queue_wait.observe(now_ns -| self.enqueued_ns);
        }

        pub fn complete(ctx: *anyopaque, resp: async_driver.QueryResponse) void {
            const self: *RuntimeAsyncContext = @ptrCast(@alignCast(ctx));
            const resolver = self.resolver;
            defer resolver.endRuntimeUse();

            const completed_ns = compat_time.monotonicNs();
            const duration_ns = completed_ns - self.started_ns;
            const completion_latency_ns = completed_ns - (if (self.driver_started_ns != 0) self.driver_started_ns else self.enqueued_ns);
            var owned = response_utils.completeQueryResponse(
                self.request_id[0..],
                self.resolver.name,
                resp,
                self.response_expectation,
            ) catch |err| {
                const local_failure = resp.failure_origin == .local or err == error.Interrupted or switch (classifyTransportFailure(err)) {
                    .allocator_out_of_memory, .fd_quota_exceeded, .system_fd_quota_exceeded, .socket_buffer_exhausted => true,
                    else => false,
                };
                if (!local_failure and err != error.Canceled and err != error.Stopping and err != error.Interrupted) {
                    self.lane.completion_batch.completion_latency.observe(completion_latency_ns);
                }
                self.lane.completion_batch.duration.observe(duration_ns);
                resolver.noteFailure(self.request_id[0..], duration_ns, err, self.entered_half_open_probe, !local_failure);
                if (err == error.Canceled or err == error.Stopping) {
                    self.deliver(.canceled);
                } else if (local_failure) {
                    self.deliver(.{ .rejected = err });
                } else {
                    self.deliver(.{ .failed = err });
                }
                return;
            };

            self.lane.completion_batch.completion_latency.observe(completion_latency_ns);
            self.lane.completion_batch.duration.observe(duration_ns);
            self.lane.completion_batch.successes += 1;
            updateEwmaLatency(&resolver.latency_ewma_x1024, duration_ns);
            decayPenalty(&resolver.penalty_ms);
            resolver.noteCircuitSuccess(self.entered_half_open_probe);
            const bucket_idx = rcodeBucketIndex(owned.effective_rcode);
            self.lane.completion_batch.rcodes[bucket_idx] += 1;
            self.deliver(.{
                .ok = .{
                    .body = upstream_async.ResponseBody.moveFrom(&owned.body),
                    .effective_rcode = owned.effective_rcode,
                },
            });
        }

        pub fn drop(ctx: *anyopaque) void {
            const self: *RuntimeAsyncContext = @ptrCast(@alignCast(ctx));
            const resolver = self.resolver;
            defer resolver.endRuntimeUse();

            const duration_ns = compat_time.monotonicNs() - self.started_ns;
            self.lane.completion_batch.duration.observe(duration_ns);
            self.resolver.noteFailure(self.request_id[0..], duration_ns, error.Canceled, self.entered_half_open_probe, false);
            self.deliver(.canceled);
        }

        fn deliver(self: *RuntimeAsyncContext, completion: upstream_async.UpstreamCompletion) void {
            self.resolver.noteQueryFinished();
            self.completion_fn(self.completion_ctx, self.generation, completion);
        }
    };

    const RuntimeCancel = struct {
        resolver: *ProtocolResolver,
        lane_index: usize,
        runtime_generation: u64,
        token: async_driver.QueryToken,

        fn cancel(self: *RuntimeCancel) void {
            // Cancellation is an existing operation, not new admission. A closed
            // gate leaves terminal delivery to the owner retiring this runtime.
            if (!(self.resolver.runtime_gate.acquire() catch return)) return;
            defer self.resolver.endRuntimeUse();
            if (self.resolver.runtime_generation.load(.acquire) != self.runtime_generation) return;
            if (self.lane_index >= self.resolver.runtime_lanes.len) return;
            self.resolver.runtime_lanes[self.lane_index].cancel(self.token);
        }
    };

    const RuntimePublish = struct {
        request: upstream_async.AsyncSubmitRequest,
        operation: upstream_async.AsyncOperation,

        fn publish(ctx: *anyopaque) bool {
            const self: *RuntimePublish = @ptrCast(@alignCast(ctx));
            return self.request.publishOperation(self.operation);
        }
    };

    pub fn submitRuntimeAsync(self: *ProtocolResolver, req: upstream_async.AsyncSubmitRequest) !upstream_async.AsyncOperation {
        _ = self.requests_total.fetchAdd(1, .monotonic);
        const started_ns = compat_time.monotonicNs();
        if (req.query_packet.len < 2) {
            self.noteAdmissionFailure(started_ns, false);
            return error.InvalidPacket;
        }
        const response_expectation = dns_packet.response_validation.queryExpectation(req.query_packet) catch |err| {
            self.noteAdmissionFailure(started_ns, false);
            return err;
        };
        self.beginRuntimeUse() catch |err| {
            self.noteAdmissionFailure(started_ns, false);
            return err;
        };
        // Publication remains live even if the owner completes before submit returns.
        defer self.endRuntimeUse();
        if (!self.runtime_ready.load(.acquire)) {
            self.noteAdmissionFailure(started_ns, false);
            return error.ProtocolHandlerNotInitialized;
        }
        self.runtime_last_used_ns.store(started_ns, .release);
        const drivers = self.async_drivers orelse {
            self.noteAdmissionFailure(started_ns, false);
            return error.ProtocolHandlerNotInitialized;
        };
        const entered_half_open_probe = self.tryEnterCircuit(started_ns) catch |err| {
            self.noteAdmissionFailure(started_ns, false);
            return err;
        };
        return self.submitRuntimeAfterCircuit(
            req,
            drivers.len,
            started_ns,
            response_expectation,
            entered_half_open_probe,
        ) catch |err| {
            self.noteAdmissionFailure(started_ns, entered_half_open_probe);
            return err;
        };
    }

    fn submitRuntimeAfterCircuit(
        self: *ProtocolResolver,
        req: upstream_async.AsyncSubmitRequest,
        driver_count: usize,
        started_ns: u64,
        response_expectation: dns_packet.response_validation.QueryExpectation,
        entered_half_open_probe: bool,
    ) !upstream_async.AsyncOperation {
        const deadline_ns = req.deadline_ns orelse started_ns + @as(u64, self.timeout_ms) * std.time.ns_per_ms;
        const hint_idx = self.async_rr_index.fetchAdd(1, .monotonic) % driver_count;
        const idx = try lane_budget.tryReserveRuntimeLane(self, driver_count, hint_idx, deadline_ns);
        const lane = &self.runtime_lanes[idx];
        errdefer {
            lane.releaseReservation();
            self.noteQueryFinished();
        }

        const token = ProtocolResolver.nextAsyncQueryToken();
        const context: RuntimeAsyncContext = .{
            .resolver = self,
            .lane = lane,
            .completion_ctx = req.completion_ctx,
            .completion_fn = req.completion_fn,
            .generation = req.generation,
            .request_id = req.request_id,
            .started_ns = started_ns,
            .enqueued_ns = 0,
            .entered_half_open_probe = entered_half_open_probe,
            .response_expectation = response_expectation,
        };

        // Completion owns a separate use from the publishing call frame.
        try self.runtime_gate.retain();
        errdefer self.endRuntimeUse();
        const runtime_operation = upstream_async.AsyncOperation.init(RuntimeCancel, .{
            .resolver = self,
            .lane_index = idx,
            .runtime_generation = self.runtime_generation.load(.acquire),
            .token = token,
        }, RuntimeCancel.cancel);
        var publish = RuntimePublish{
            .request = req,
            .operation = runtime_operation,
        };
        const cancel_after_publish = try lane.submit(.{
            .token = token,
            .request_id = req.request_id,
            .dns_query = req.query_packet,
            .deadline_ns = deadline_ns,
        }, runtime_lane.CompletionSink.init(RuntimeAsyncContext, context), .{
            .ctx = &publish,
            .publish = RuntimePublish.publish,
        });

        if (cancel_after_publish) {
            var cancel_operation = runtime_operation;
            cancel_operation.cancel();
        }
        return runtime_operation;
    }
};
