// observability/metrics_process.zig - process metrics sampler and snapshot

const std = @import("std");
const platform = @import("../platform/mod.zig");
const logger = @import("logger.zig");
const snapshots = @import("metrics_snapshots.zig");
const runtime_threading = @import("../runtime/threading.zig");

const SCOPE = "observability.metrics_process";

const compat_poll = platform.compat.poll;
const compat_process = platform.compat.process;
const compat_socket = platform.compat.socket;
const compat_time = platform.compat.time;
const compat_wakeup = platform.compat.wakeup;

const PROCESS_CPU_WINDOW_NS: u64 = 30 * std.time.ns_per_s;
const PROCESS_SAMPLE_INTERVAL_NS: u64 = 10 * std.time.ns_per_s;
const PROCESS_SAMPLE_CAPACITY: usize = PROCESS_CPU_WINDOW_NS / PROCESS_SAMPLE_INTERVAL_NS + 1;

const ProcessSnapshot = snapshots.ProcessSnapshot;

const ProcessCpuSample = struct {
    monotonic_ns: u64 = 0,
    cpu: compat_process.ProcessCpuStats = .{ .user_ns = 0, .system_ns = 0 },
};

pub const ProcessSampler = struct {
    io: std.Io,
    stop_requested: std.atomic.Value(bool) = std.atomic.Value(bool).init(false),
    thread: ?std.Thread = null,
    wakeup: compat_wakeup.WakeupSocket,
    mutex: std.Io.Mutex = .init,
    cpu_samples: [PROCESS_SAMPLE_CAPACITY]ProcessCpuSample = @splat(.{}),
    cpu_samples_len: usize = 0,
    cpu_samples_next: usize = 0,

    pub fn init(io: std.Io) !ProcessSampler {
        return .{
            .io = io,
            .wakeup = try compat_wakeup.WakeupSocket.init(),
        };
    }

    pub fn deinit(self: *ProcessSampler) void {
        self.stop();
        self.wakeup.deinit();
    }

    pub fn start(self: *ProcessSampler) !void {
        self.stop_requested.store(false, .release);
        self.thread = try runtime_threading.spawn(samplerMain, .{self});
    }

    pub fn stop(self: *ProcessSampler) void {
        self.stop_requested.store(true, .release);
        self.wakeup.trigger();
        if (self.thread) |thread| {
            thread.join();
            self.thread = null;
        }
    }

    pub fn recordCpuSample(self: *ProcessSampler) void {
        const cpu = compat_process.readProcessCpu(self.io) catch return;
        const sample = ProcessCpuSample{
            .monotonic_ns = compat_time.monotonicNs(),
            .cpu = cpu,
        };

        self.mutex.lockUncancelable(self.io);
        defer self.mutex.unlock(self.io);

        self.cpu_samples[self.cpu_samples_next] = sample;
        self.cpu_samples_next = (self.cpu_samples_next + 1) % PROCESS_SAMPLE_CAPACITY;
        if (self.cpu_samples_len < PROCESS_SAMPLE_CAPACITY) {
            self.cpu_samples_len += 1;
        }
    }

    pub fn snapshot(self: *const ProcessSampler) ProcessSnapshot {
        const logical_cpu_count = compat_process.logicalCpuCount();
        var process_snapshot = ProcessSnapshot{ .logical_cpu_count = logical_cpu_count };

        if (compat_process.readProcessStatus(self.io)) |status| {
            if (status.memory) |memory| {
                process_snapshot.resident_memory_bytes = memory.resident_bytes;
                process_snapshot.peak_resident_memory_bytes = memory.peak_resident_bytes;
                process_snapshot.virtual_memory_bytes = memory.virtual_bytes;
                process_snapshot.available = true;
            } else |_| {}
            if (status.threads) |threads| {
                process_snapshot.thread_count = threads.thread_count;
                process_snapshot.available = true;
            } else |_| {}
        } else |_| {}

        if (compat_process.readProcessFd(self.io)) |fd| {
            process_snapshot.open_fd_count = fd.open_count;
            process_snapshot.fd_soft_limit = fd.soft_limit;
            process_snapshot.fd_hard_limit = fd.hard_limit;
            process_snapshot.fd_pressure_x10000 = if (fd.soft_limit == 0)
                0
            else
                @intCast(@min(@as(u64, 10000), (fd.open_count * 10000) / fd.soft_limit));
            process_snapshot.available = true;
        } else |_| {}

        const socket_stats = compat_socket.resourceStats();
        process_snapshot.socket_process_fd_quota_exceeded_total = socket_stats.process_fd_quota_exceeded_total;
        process_snapshot.socket_system_fd_quota_exceeded_total = socket_stats.system_fd_quota_exceeded_total;
        process_snapshot.socket_resource_exhausted_total = socket_stats.system_resources_total;
        process_snapshot.socket_reuseport_enabled_total = socket_stats.reuseport_enabled_total;
        process_snapshot.socket_reuseport_unsupported_total = socket_stats.reuseport_unsupported_total;
        process_snapshot.socket_reuseport_failed_total = socket_stats.reuseport_failed_total;
        if (socket_stats.process_fd_quota_exceeded_total != 0 or
            socket_stats.system_fd_quota_exceeded_total != 0 or
            socket_stats.system_resources_total != 0 or
            socket_stats.reuseport_enabled_total != 0 or
            socket_stats.reuseport_unsupported_total != 0 or
            socket_stats.reuseport_failed_total != 0)
        {
            process_snapshot.available = true;
        }

        if (compat_process.readProcessCpu(self.io)) |cpu| {
            const current_monotonic_ns = compat_time.monotonicNs();
            process_snapshot.cpu_user_seconds_total = @as(f64, @floatFromInt(cpu.user_ns)) / @as(f64, @floatFromInt(std.time.ns_per_s));
            process_snapshot.cpu_system_seconds_total = @as(f64, @floatFromInt(cpu.system_ns)) / @as(f64, @floatFromInt(std.time.ns_per_s));
            process_snapshot.cpu_usage_percent_30s = self.computeCpuUsagePercent(cpu, current_monotonic_ns, logical_cpu_count);
            process_snapshot.available = true;
        } else |_| {}

        return process_snapshot;
    }

    fn samplerMain(self: *ProcessSampler) void {
        defer {
            self.mutex.lockUncancelable(self.io);
            self.cpu_samples_len = 0;
            self.cpu_samples_next = 0;
            self.mutex.unlock(self.io);
        }

        var next_sample_ns = compat_time.monotonicNs() + PROCESS_SAMPLE_INTERVAL_NS;
        while (!self.stop_requested.load(.acquire)) {
            var fds = [_]compat_poll.pollfd{.{
                .fd = self.wakeup.recv_sock,
                .events = @intCast(compat_poll.POLL.IN),
                .revents = 0,
            }};
            const timeout_ms = compat_time.pollTimeoutMs(next_sample_ns -| compat_time.monotonicNs());
            const ready = compat_poll.poll(&fds, timeout_ms) catch |err| {
                if (err == error.Interrupted) continue;
                logger.err(SCOPE, "进程指标采样 poll 失败: error={s}", .{@errorName(err)});
                break;
            };
            if (ready != 0 and compat_poll.hasError(fds[0].revents)) {
                logger.err(SCOPE, "进程指标采样 wakeup fd 失效: revents={d}", .{fds[0].revents});
                break;
            }
            const input_mask: compat_poll.Revents = @intCast(compat_poll.POLL.IN);
            if (ready != 0 and (fds[0].revents & input_mask) != 0) {
                self.wakeup.drain() catch |err| {
                    logger.err(SCOPE, "进程指标采样 wakeup 消费失败: error={s}", .{@errorName(err)});
                    break;
                };
            }
            if (self.stop_requested.load(.acquire)) break;
            const now_ns = compat_time.monotonicNs();
            if (now_ns < next_sample_ns) continue;

            self.recordCpuSample();
            next_sample_ns = compat_time.monotonicNs() + PROCESS_SAMPLE_INTERVAL_NS;
        }
    }

    fn computeCpuUsagePercent(self: *const ProcessSampler, current_cpu: compat_process.ProcessCpuStats, current_monotonic_ns: u64, logical_cpu_count: usize) f64 {
        const mutex = @constCast(&self.mutex);
        mutex.lockUncancelable(self.io);
        defer mutex.unlock(self.io);

        if (self.cpu_samples_len == 0) return 0;

        const oldest_index = if (self.cpu_samples_len == PROCESS_SAMPLE_CAPACITY)
            self.cpu_samples_next
        else
            0;
        const oldest = self.cpu_samples[oldest_index];
        if (oldest.monotonic_ns == 0 or current_monotonic_ns <= oldest.monotonic_ns) return 0;

        const current_total = current_cpu.totalNs();
        const oldest_total = oldest.cpu.totalNs();
        if (current_total <= oldest_total) return 0;

        const wall_ns = current_monotonic_ns - oldest.monotonic_ns;
        const total_ns = current_total - oldest_total;
        const cpu_count = @max(@as(usize, 1), logical_cpu_count);
        const denominator = @as(f64, @floatFromInt(wall_ns)) * @as(f64, @floatFromInt(cpu_count));
        if (denominator == 0) return 0;

        const usage = (@as(f64, @floatFromInt(total_ns)) / denominator) * 100.0;
        return @min(usage, 100.0);
    }
};
