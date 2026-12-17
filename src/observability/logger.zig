// Global synchronous/asynchronous logger and log file rotation.

const std = @import("std");
const compat_atomic = @import("../platform/mod.zig").compat.atomic;
const platform = @import("../platform/mod.zig");
const compat_console = platform.compat.console;
const logger_async = @import("logger_async.zig");
const logger_message = @import("logger_message.zig");
const logger_prefix = @import("logger_prefix.zig");
const logger_rotation = @import("logger_rotation.zig");
const logger_timing = @import("logger_timing.zig");
const runtime_threading = @import("../runtime/threading.zig");

const SCOPE = "observability.logger";

pub const elapsedSinceNs = logger_timing.elapsedSinceNs;

// 生成8位随机请求ID（字母+数字）；单次 u64 快速 PRNG 取值 + 编译期常量 62 进制编码，避免 8 次拒绝采样。
pub fn generateRequestId(buf: *[8]u8) void {
    const chars = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";
    var v = platform.compat.random.fastSeed();
    inline for (0..8) |i| {
        buf[i] = chars[@intCast(v % 62)];
        v /= 62;
    }
}

pub const Level = enum {
    debug,
    info,
    warn,
    err,

    pub fn fromString(s: []const u8) !Level {
        if (std.mem.eql(u8, s, "debug")) return .debug;
        if (std.mem.eql(u8, s, "info")) return .info;
        if (std.mem.eql(u8, s, "warn")) return .warn;
        if (std.mem.eql(u8, s, "error") or std.mem.eql(u8, s, "err")) return .err;
        return error.InvalidLogLevel;
    }
};

pub const RotateConfig = logger_rotation.RotateConfig;

pub const Logger = struct {
    level: Level,
    io: std.Io,
    file: ?std.Io.File = null,
    file_pos: u64 = 0,
    is_file_sink: bool = false,
    reopen_backoff_until_ns: u64 = 0,
    sink_write_error_total: compat_atomic.Value(u64) = compat_atomic.Value(u64).init(0),
    sink_error_reported: bool = false,
    output_path: ?[]u8 = null,
    allocator: std.mem.Allocator,

    /// 轮转运行时状态（仅在文件输出时生效）
    rotate: ?RotateState = null,
    archive_files: std.ArrayList([]u8) = .empty,

    // 异步日志：后台写线程 + 有界优先级队列。
    //
    // - debug/info 为 warn/error 预留容量，达到低优先级阈值时丢弃并累计统计。
    // - warn/error 可使用预留容量；队列完全占满时丢弃并累计统计。
    // - 性能：业务线程只做轻量格式化 + 入队；耗时的时间戳/时区计算、request timing 以及文件 I/O 全部在写线程串行完成。
    // - 线程模型：时间戳/时区格式化固定在写线程执行，既减少热路径重复计算，也避免多线程同时读取 zoneinfo。
    async: AsyncState,

    // 时间戳前缀缓存（按秒刷新）：减少写线程格式化开销。
    prefix_cache: PrefixCache = .{},

    // 请求耗时追踪：为带 request_id 的日志自动追加 +Xms（从该 request_id 首次出现开始计时）。
    // - 这是“全自动”方案：无需在各层显式传入 start_ns，也不用改所有调用点。
    // - 但为了避免长时间运行时 map 无限增长，这里做了过期清理（按 last_seen 进行 TTL 淘汰），并设置硬上限兜底。
    request_timing: logger_timing.RequestTimingTracker = .{},

    // 高日志量场景靠 debug/info 丢弃计数削峰；默认队列不要长期占住多余 RSS。
    const DEFAULT_QUEUE_CAPACITY: usize = 256;
    pub const MAX_MESSAGE_BYTES: usize = 2048;
    // 文件 sink 批量写缓冲适当放大，减少高日志量场景下的 write 系统调用频率。
    // 这里优先提升吞吐，不再刻意压低批缓冲占用。
    const OUT_BATCH_BYTES: usize = 256 * 1024;
    // Zig's DEFLATE compressor returns a roughly 224 KiB value and needs more than the
    // production default stack once compiler temporaries are included during rotation.
    const WRITER_STACK_BYTES: usize = 2 * 1024 * 1024;
    const FLUSH_MAX_LATENCY_NS: u64 = std.time.ns_per_s;
    const SLOW_SINK_NS: u64 = FLUSH_MAX_LATENCY_NS;
    const REOPEN_BACKOFF_NS: u64 = 5 * std.time.ns_per_s;

    const RotateState = logger_rotation.RotateState;
    const AsyncTypes = logger_async.Types(Level, MAX_MESSAGE_BYTES);
    pub const AsyncItem = AsyncTypes.Item;
    pub const QueuePollResult = AsyncTypes.QueuePollResult;
    pub const DroppedSummary = AsyncTypes.DroppedSummary;
    pub const Stats = struct {
        enabled: bool = true,
        queue_capacity: usize = 0,
        queue_depth: usize = 0,
        queue_high_water: usize = 0,
        queue_slot_bytes: usize = 0,
        queue_bytes: u64 = 0,
        dropped_debug_total: u64 = 0,
        dropped_info_total: u64 = 0,
        dropped_warn_total: u64 = 0,
        dropped_error_total: u64 = 0,
        slow_sink_total: u64 = 0,
        sink_write_error_total: u64 = 0,
    };
    const AsyncState = AsyncTypes.State;
    const PrefixCache = logger_prefix.PrefixCache;

    pub fn init(io: std.Io, allocator: std.mem.Allocator, level: Level, output: ?[]const u8, rotate_cfg: ?RotateConfig) !*Logger {
        const logger = try allocator.create(Logger);
        errdefer allocator.destroy(logger);

        logger.* = .{
            .level = level,
            .io = io,
            .allocator = allocator,
            .output_path = null,
            .rotate = null,
            .archive_files = .empty,
            .request_timing = .{},
            .async = .{},
            .prefix_cache = .{},
        };
        errdefer logger_rotation.deinitArchiveTracking(logger);
        errdefer if (logger.file) |f| f.close(io);
        errdefer if (logger.output_path) |p| allocator.free(p);

        const queue_capacity = Logger.DEFAULT_QUEUE_CAPACITY;
        try logger.async.init(allocator, queue_capacity);
        errdefer logger.async.deinit(allocator);

        // Treat null or "console" as console output; otherwise write to a file sink.
        const is_console = output == null or std.mem.eql(u8, output.?, "console");

        if (!is_console) {
            const path = output.?;
            logger.is_file_sink = true;
            logger.output_path = try allocator.dupe(u8, path);
            logger.file = try platform.compat.fs.createFile(io, logger.output_path.?, .{ .truncate = false, .read = true });
            const st = try logger.file.?.stat(io);
            logger.file_pos = st.size;

            if (rotate_cfg) |cfg| {
                logger.rotate = try logger_rotation.buildRotateState(cfg, if (st.size > 0) st.mtime.toSeconds() else null);
                try logger_rotation.initArchiveTracking(logger);
            }

            var tz_buf: [16]u8 = undefined;
            const tz_str = platform.compat.time.formatCurrentTimezoneOffset(&tz_buf) catch "+00:00";
            logger.syncLogLine(.info, SCOPE, null, null, "日志系统初始化完成，输出到文件: {s} (时区: {s}, queue_capacity={d})", .{ logger.output_path.?, tz_str, queue_capacity });
            if (logger.rotate) |r| {
                logger.syncLogLine(
                    .info,
                    SCOPE,
                    null,
                    null,
                    "日志轮转已启用: max_size_bytes={?d}, daily={any}, max_files={d}",
                    .{ r.max_size_bytes, r.daily, r.max_files },
                );
            }
        } else {
            var tz_buf: [16]u8 = undefined;
            const tz_str = platform.compat.time.formatCurrentTimezoneOffset(&tz_buf) catch "+00:00";
            logger.syncLogLine(.info, SCOPE, null, null, "日志系统初始化完成，输出到控制台 (时区: {s}, queue_capacity={d})", .{ tz_str, queue_capacity });
        }

        const batch_buf = try allocator.alloc(u8, OUT_BATCH_BYTES);
        errdefer allocator.free(batch_buf);

        // 启动后台写线程。
        // 初始化日志本身已经同步写出（便于尽早看到）；后续日志走队列异步写。
        logger.async.thread = try runtime_threading.spawnWithStackSize(WRITER_STACK_BYTES, Logger.writerThreadMain, .{ logger, batch_buf });

        return logger;
    }

    pub fn deinit(self: *Logger) void {
        // 先停止写线程并 flush 队列。
        self.async.mutex.lockUncancelable(self.io);
        self.async.stopping = true;
        self.async.not_empty.broadcast(self.io);
        self.async.mutex.unlock(self.io);

        if (self.async.thread) |t| t.join();

        if (self.file != null) {
            // 关闭前同步写一条（避免进入已停止的队列）。
            self.syncLogLine(.info, SCOPE, null, null, "关闭日志文件", .{});
        }
        // The shutdown message may rotate or fail to reopen the active file.
        if (self.file) |f| {
            f.close(self.io);
            self.file = null;
        }

        logger_rotation.deinitArchiveTracking(self);
        if (self.output_path) |p| {
            self.allocator.free(p);
            self.output_path = null;
        }

        self.request_timing.deinit(self.allocator);
        self.async.deinit(self.allocator);
        self.allocator.destroy(self);
    }

    fn getOrInitElapsedNs(self: *Logger, request_id: []const u8, now_ns: u64) ?u64 {
        return self.request_timing.getOrInitElapsedNs(self.allocator, request_id, now_ns);
    }

    fn formatMessage(buf: []u8, comptime fmt: []const u8, args: anytype) []const u8 {
        return logger_message.formatMessage(MAX_MESSAGE_BYTES, buf, fmt, args);
    }

    fn enqueue(self: *Logger, level: Level, scope: []const u8, has_request_id: bool, request_id: [8]u8, now_ns: u64, msg: []const u8) void {
        logger_async.Handler(Logger, Level).enqueue(self, level, scope, has_request_id, request_id, now_ns, msg);
    }

    fn takeDroppedSummary(self: *Logger) DroppedSummary {
        return logger_async.Handler(Logger, Level).takeDroppedSummary(self);
    }

    pub fn snapshotStats(self: *Logger) Stats {
        self.async.mutex.lockUncancelable(self.io);
        defer self.async.mutex.unlock(self.io);

        return .{
            .queue_capacity = self.async.items.len,
            .queue_depth = self.async.count,
            .queue_high_water = self.async.high_water,
            .queue_slot_bytes = @sizeOf(AsyncItem),
            .queue_bytes = @as(u64, @intCast(self.async.items.len * @sizeOf(AsyncItem))),
            .dropped_debug_total = self.async.dropped_debug_total,
            .dropped_info_total = self.async.dropped_info_total,
            .dropped_warn_total = self.async.dropped_warn_total,
            .dropped_error_total = self.async.dropped_error_total,
            .slow_sink_total = self.async.slow_sink_total.load(.monotonic),
            .sink_write_error_total = self.sink_write_error_total.load(.monotonic),
        };
    }

    fn appendDroppedSummary(self: *Logger, batch_buf: []u8, batch_len: *usize, last_flush_ns: *u64) void {
        const dropped = self.takeDroppedSummary();
        if (dropped.debug == 0 and dropped.info == 0 and dropped.warn == 0 and dropped.err == 0) return;

        self.prefix_cache.refreshIfNeeded();

        var line_buf: [256]u8 = undefined;
        const line = std.mem.print(
            &line_buf,
            "{s} [{s}] [{s}] 日志队列已满，丢弃: debug={d} info={d} warn={d} error={d}\n",
            .{ self.prefix_cache.buf[0..self.prefix_cache.len], SCOPE, "WARN ", dropped.debug, dropped.info, dropped.warn, dropped.err },
        ) catch return;

        if ((batch_len.* + line.len) > batch_buf.len) {
            self.flushBatch(batch_buf[0..batch_len.*]);
            batch_len.* = 0;
            last_flush_ns.* = platform.compat.time.monotonicNs();
        }

        @memcpy(batch_buf[batch_len.* .. batch_len.* + line.len], line);
        batch_len.* += line.len;
    }

    fn pop(self: *Logger, out: *AsyncItem) QueuePollResult {
        return logger_async.Handler(Logger, Level).pop(self, out);
    }

    fn tryPop(self: *Logger, out: *AsyncItem) QueuePollResult {
        return logger_async.Handler(Logger, Level).tryPop(self, out);
    }

    fn writerThreadMain(self: *Logger, batch_buf: []u8) void {
        defer self.allocator.free(batch_buf);
        var batch_len: usize = 0;

        // 记录上次 flush 时间，用于控制最大“可见延迟”。
        // 当日志量很小、不足以填满 batch 时，也要确保文件能在 1s 内看到更新。
        var last_flush_ns: u64 = platform.compat.time.monotonicNs();

        var item: AsyncItem = undefined;
        while (true) {
            const poll = blk: {
                // 取一条日志：
                // - 没有 pending batch 时：阻塞等待（节省 CPU）
                // - 有 pending batch 时：尽量不无限阻塞，便于按 1s 最大延迟 flush
                if (batch_len == 0) {
                    break :blk self.pop(&item);
                } else {
                    break :blk self.tryPop(&item);
                }
            };

            self.appendDroppedSummary(batch_buf[0..], &batch_len, &last_flush_ns);

            if (!poll.has_item) {
                // stopping 且队列已空：退出前把剩余 batch flush 掉。
                if (poll.stopping and poll.remaining_count == 0) break;

                if (batch_len != 0) {
                    self.flushBatch(batch_buf[0..batch_len]);
                    batch_len = 0;
                    last_flush_ns = platform.compat.time.monotonicNs();
                }
                continue;
            }

            // 构造完整日志行（时间戳 + scope + level + request_id/+ms + message）。
            self.prefix_cache.refreshIfNeeded();

            const level_str = switch (item.level) {
                .debug => "DEBUG",
                .info => "INFO ",
                .warn => "WARN ",
                .err => "ERROR",
            };

            const msg = item.msg_buf[0..@intCast(item.msg_len)];
            const scope = item.scope();

            var line_buf: [8192]u8 = undefined;
            const line = if (item.has_request_id) blk: {
                const req_slice: []const u8 = item.request_id[0..8];
                const elapsed_ns_opt = self.getOrInitElapsedNs(req_slice, item.now_ns);
                if (elapsed_ns_opt) |elapsed_ns| {
                    var elapsed_buf: [64]u8 = undefined;
                    const elapsed_str = logger_timing.formatElapsedInto(&elapsed_buf, elapsed_ns) catch {
                        break :blk std.mem.print(
                            &line_buf,
                            "{s} [{s}] [{s}] [{s}] {s}\n",
                            .{ self.prefix_cache.buf[0..self.prefix_cache.len], scope, level_str, req_slice, msg },
                        ) catch continue;
                    };
                    break :blk std.mem.print(
                        &line_buf,
                        "{s} [{s}] [{s}] [{s}] [{s}] {s}\n",
                        .{ self.prefix_cache.buf[0..self.prefix_cache.len], scope, level_str, req_slice, elapsed_str, msg },
                    ) catch continue;
                }
                break :blk std.mem.print(
                    &line_buf,
                    "{s} [{s}] [{s}] [{s}] {s}\n",
                    .{ self.prefix_cache.buf[0..self.prefix_cache.len], scope, level_str, req_slice, msg },
                ) catch continue;
            } else std.mem.print(
                &line_buf,
                "{s} [{s}] [{s}] {s}\n",
                .{ self.prefix_cache.buf[0..self.prefix_cache.len], scope, level_str, msg },
            ) catch continue;

            // 条件 1：batch 超过阈值（这里阈值与 batch_buf 容量一致）则 flush。
            if ((batch_len + line.len) > batch_buf.len) {
                const now = platform.compat.time.monotonicNs();
                self.flushBatch(batch_buf[0..batch_len]);
                batch_len = 0;
                last_flush_ns = now;
            }

            @memcpy(batch_buf[batch_len .. batch_len + line.len], line);
            batch_len += line.len;

            // 条件 3：超过 1000ms 未 flush。
            {
                const now = platform.compat.time.monotonicNs();
                if (batch_len != 0 and elapsedSinceNs(now, last_flush_ns) >= FLUSH_MAX_LATENCY_NS) {
                    self.flushBatch(batch_buf[0..batch_len]);
                    batch_len = 0;
                    last_flush_ns = now;
                    continue;
                }
            }

            // 条件 2：队列暂时清空则 flush（让“突发一波”日志在结束时尽快可见）。
            if (batch_len != 0 and poll.remaining_count == 0) {
                const now = platform.compat.time.monotonicNs();
                self.flushBatch(batch_buf[0..batch_len]);
                batch_len = 0;
                last_flush_ns = now;
            }
        }

        if (batch_len != 0) self.flushBatch(batch_buf[0..batch_len]);
    }

    fn tryReopenFileSink(self: *Logger, now_ns: u64) bool {
        const path = self.output_path orelse return false;
        const reopened = platform.compat.fs.createFile(self.io, path, .{ .truncate = false, .read = true }) catch {
            self.reopen_backoff_until_ns = now_ns + REOPEN_BACKOFF_NS;
            return false;
        };
        const st = reopened.stat(self.io) catch {
            reopened.close(self.io);
            self.reopen_backoff_until_ns = now_ns + REOPEN_BACKOFF_NS;
            return false;
        };
        self.file = reopened;
        self.file_pos = st.size;
        self.sink_error_reported = false;
        return true;
    }

    fn flushBatch(self: *Logger, data: []const u8) void {
        if (data.len == 0) return;

        const start_ns = platform.compat.time.monotonicNs();
        if (self.is_file_sink) {
            if (self.file != null) {
                logger_rotation.rotateIfNeeded(self, data.len);
                if (self.file == null) {
                    self.reopen_backoff_until_ns = start_ns + REOPEN_BACKOFF_NS;
                    _ = self.sink_write_error_total.fetchAdd(1, .monotonic);
                    return;
                }
            } else {
                if (start_ns < self.reopen_backoff_until_ns or !self.tryReopenFileSink(start_ns)) {
                    _ = self.sink_write_error_total.fetchAdd(1, .monotonic);
                    return;
                }
            }

            const active_file = self.file.?;
            active_file.writePositionalAll(self.io, data, self.file_pos) catch |write_err| {
                _ = self.sink_write_error_total.fetchAdd(1, .monotonic);
                if (!self.sink_error_reported) {
                    var error_buf: [160]u8 = undefined;
                    const message = std.mem.print(&error_buf, "[observability.logger] 日志文件写入失败: {s}\n", .{@errorName(write_err)}) catch "[observability.logger] 日志文件写入失败\n";
                    compat_console.writeAll(message);
                    self.sink_error_reported = true;
                }
                return;
            };
            self.sink_error_reported = false;
            self.file_pos += data.len;
        } else {
            compat_console.writeAll(data);
        }
        if (elapsedSinceNs(platform.compat.time.monotonicNs(), start_ns) >= SLOW_SINK_NS) {
            _ = self.async.slow_sink_total.fetchAdd(1, .monotonic);
        }
    }

    fn syncLogLine(self: *Logger, level: Level, scope: []const u8, request_id: ?[]const u8, now_ns: ?u64, comptime fmt: []const u8, args: anytype) void {
        if (@backingInt(level) < @backingInt(self.level)) return;

        // 同步写（仅用于 init/deinit 等少量场景）。
        self.prefix_cache.refreshIfNeeded();

        const level_str = switch (level) {
            .debug => "DEBUG",
            .info => "INFO ",
            .warn => "WARN ",
            .err => "ERROR",
        };

        var msg_buf: [MAX_MESSAGE_BYTES]u8 = undefined;
        const msg = formatMessage(&msg_buf, fmt, args);

        var line_buf: [8192]u8 = undefined;
        const line = if (request_id) |rid|
            if (now_ns) |ns| blk: {
                const elapsed_ns_opt = self.getOrInitElapsedNs(rid, ns);
                if (elapsed_ns_opt) |elapsed_ns| {
                    var elapsed_buf: [64]u8 = undefined;
                    const elapsed_str = logger_timing.formatElapsedInto(&elapsed_buf, elapsed_ns) catch {
                        break :blk std.mem.print(
                            &line_buf,
                            "{s} [{s}] [{s}] [{s}] {s}\n",
                            .{ self.prefix_cache.buf[0..self.prefix_cache.len], scope, level_str, rid, msg },
                        ) catch return;
                    };
                    break :blk std.mem.print(
                        &line_buf,
                        "{s} [{s}] [{s}] [{s}] [{s}] {s}\n",
                        .{ self.prefix_cache.buf[0..self.prefix_cache.len], scope, level_str, rid, elapsed_str, msg },
                    ) catch return;
                }
                break :blk std.mem.print(
                    &line_buf,
                    "{s} [{s}] [{s}] [{s}] {s}\n",
                    .{ self.prefix_cache.buf[0..self.prefix_cache.len], scope, level_str, rid, msg },
                ) catch return;
            } else std.mem.print(
                &line_buf,
                "{s} [{s}] [{s}] [{s}] {s}\n",
                .{ self.prefix_cache.buf[0..self.prefix_cache.len], scope, level_str, rid, msg },
            ) catch return
        else
            std.mem.print(
                &line_buf,
                "{s} [{s}] [{s}] {s}\n",
                .{ self.prefix_cache.buf[0..self.prefix_cache.len], scope, level_str, msg },
            ) catch return;

        self.flushBatch(line);
    }

    fn logInternal(self: *Logger, level: Level, scope: []const u8, comptime fmt: []const u8, args: anytype) void {
        if (@backingInt(level) < @backingInt(self.level)) return;

        var msg_buf: [MAX_MESSAGE_BYTES]u8 = undefined;
        const msg = formatMessage(&msg_buf, fmt, args);

        self.enqueue(level, scope, false, @as([8]u8, @splat(0)), platform.compat.time.monotonicNs(), msg);
    }

    fn logInternalWithId(self: *Logger, level: Level, scope: []const u8, request_id: []const u8, comptime fmt: []const u8, args: anytype) void {
        if (@backingInt(level) < @backingInt(self.level)) return;

        var msg_buf: [MAX_MESSAGE_BYTES]u8 = undefined;
        const msg = formatMessage(&msg_buf, fmt, args);

        var rid: [8]u8 = @splat(0);
        if (request_id.len >= 8) {
            @memcpy(rid[0..8], request_id[0..8]);
        }

        self.enqueue(level, scope, request_id.len >= 8, rid, platform.compat.time.monotonicNs(), msg);
    }

    pub fn debug(self: *Logger, scope: []const u8, comptime fmt: []const u8, args: anytype) void {
        self.logInternal(.debug, scope, fmt, args);
    }

    pub fn info(self: *Logger, scope: []const u8, comptime fmt: []const u8, args: anytype) void {
        self.logInternal(.info, scope, fmt, args);
    }

    pub fn warn(self: *Logger, scope: []const u8, comptime fmt: []const u8, args: anytype) void {
        self.logInternal(.warn, scope, fmt, args);
    }

    pub fn err(self: *Logger, scope: []const u8, comptime fmt: []const u8, args: anytype) void {
        self.logInternal(.err, scope, fmt, args);
    }

    // 带请求ID的日志方法
    pub fn debugWithId(self: *Logger, scope: []const u8, request_id: []const u8, comptime fmt: []const u8, args: anytype) void {
        self.logInternalWithId(.debug, scope, request_id, fmt, args);
    }

    pub fn infoWithId(self: *Logger, scope: []const u8, request_id: []const u8, comptime fmt: []const u8, args: anytype) void {
        self.logInternalWithId(.info, scope, request_id, fmt, args);
    }

    pub fn warnWithId(self: *Logger, scope: []const u8, request_id: []const u8, comptime fmt: []const u8, args: anytype) void {
        self.logInternalWithId(.warn, scope, request_id, fmt, args);
    }

    pub fn errWithId(self: *Logger, scope: []const u8, request_id: []const u8, comptime fmt: []const u8, args: anytype) void {
        self.logInternalWithId(.err, scope, request_id, fmt, args);
    }
};

var global_logger: std.atomic.Value(?*Logger) = .init(null);

pub fn init(io: std.Io, allocator: std.mem.Allocator, level: Level, output: ?[]const u8, rotate_cfg: ?RotateConfig) !void {
    const new_logger = try Logger.init(io, allocator, level, output, rotate_cfg);
    if (global_logger.swap(new_logger, .acq_rel)) |prev| {
        prev.deinit();
    }
}

pub fn deinit() void {
    if (global_logger.swap(null, .acq_rel)) |logger| {
        logger.deinit();
    }
}

pub fn get() *Logger {
    return global_logger.load(.acquire) orelse unreachable;
}

pub fn isInitialized() bool {
    return global_logger.load(.acquire) != null;
}

pub fn snapshotStats() Logger.Stats {
    if (global_logger.load(.acquire)) |logger| return logger.snapshotStats();
    return .{ .enabled = false };
}

pub fn wouldLog(level: Level) bool {
    const logger = global_logger.load(.acquire) orelse return false;
    return @backingInt(level) >= @backingInt(logger.level);
}

pub fn debug(scope: []const u8, comptime fmt: []const u8, args: anytype) void {
    if (global_logger.load(.acquire)) |logger| logger.debug(scope, fmt, args);
}

pub fn info(scope: []const u8, comptime fmt: []const u8, args: anytype) void {
    if (global_logger.load(.acquire)) |logger| logger.info(scope, fmt, args);
}

pub fn warn(scope: []const u8, comptime fmt: []const u8, args: anytype) void {
    if (global_logger.load(.acquire)) |logger| logger.warn(scope, fmt, args);
}

pub fn err(scope: []const u8, comptime fmt: []const u8, args: anytype) void {
    if (global_logger.load(.acquire)) |logger| logger.err(scope, fmt, args);
}

pub fn debugWithId(scope: []const u8, request_id: []const u8, comptime fmt: []const u8, args: anytype) void {
    if (global_logger.load(.acquire)) |logger| logger.debugWithId(scope, request_id, fmt, args);
}

pub fn infoWithId(scope: []const u8, request_id: []const u8, comptime fmt: []const u8, args: anytype) void {
    if (global_logger.load(.acquire)) |logger| logger.infoWithId(scope, request_id, fmt, args);
}

pub fn warnWithId(scope: []const u8, request_id: []const u8, comptime fmt: []const u8, args: anytype) void {
    if (global_logger.load(.acquire)) |logger| logger.warnWithId(scope, request_id, fmt, args);
}

pub fn errWithId(scope: []const u8, request_id: []const u8, comptime fmt: []const u8, args: anytype) void {
    if (global_logger.load(.acquire)) |logger| logger.errWithId(scope, request_id, fmt, args);
}
