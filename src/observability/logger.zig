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

    rotate: ?RotateState = null,
    archive_files: std.ArrayList([]u8) = .empty,

    // Reserve queue space for warnings and errors during bursts.
    async: AsyncState,

    prefix_cache: PrefixCache = .{},

    request_timing: logger_timing.RequestTimingTracker = .{},

    const DEFAULT_QUEUE_CAPACITY: usize = 256;
    pub const MAX_MESSAGE_BYTES: usize = 2048;
    const OUT_BATCH_BYTES: usize = 256 * 1024;
    // Zig's DEFLATE compressor returns a roughly 224 KiB value and needs more than the
    // production default stack once compiler temporaries are included during rotation.
    const WRITER_STACK_BYTES: usize = 2 * 1024 * 1024;
    const FLUSH_MAX_LATENCY_NS: u64 = std.time.ns_per_s;
    const SLOW_SINK_NS: u64 = FLUSH_MAX_LATENCY_NS;
    const REOPEN_BACKOFF_NS: u64 = 5 * std.time.ns_per_s;

    const RotateState = logger_rotation.RotateState;
    const Queue = logger_async.Handler(Logger, Level);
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
            const st = try logger_rotation.openForAppend(logger, path);

            if (rotate_cfg) |cfg| {
                logger.rotate = try logger_rotation.buildRotateState(cfg, if (st.size > 0) st.mtime.toSeconds() else null);
                try logger_rotation.initArchiveTracking(logger);
            }

            var tz_buf: [16]u8 = undefined;
            const tz_str = platform.compat.time.formatCurrentTimezoneOffset(&tz_buf) catch "+00:00";
            logger.syncInfo("日志系统初始化完成，输出到文件: {s} (时区: {s}, queue_capacity={d})", .{ logger.output_path.?, tz_str, queue_capacity });
            if (logger.rotate) |r| {
                logger.syncInfo(
                    "日志轮转已启用: max_size_bytes={?d}, daily={any}, max_files={d}",
                    .{ r.max_size_bytes, r.daily, r.max_files },
                );
            }
        } else {
            var tz_buf: [16]u8 = undefined;
            const tz_str = platform.compat.time.formatCurrentTimezoneOffset(&tz_buf) catch "+00:00";
            logger.syncInfo("日志系统初始化完成，输出到控制台 (时区: {s}, queue_capacity={d})", .{ tz_str, queue_capacity });
        }

        const batch_buf = try allocator.alloc(u8, OUT_BATCH_BYTES);
        errdefer allocator.free(batch_buf);

        // Startup logs are synchronous until the writer takes over.
        logger.async.thread = try runtime_threading.spawnWithStackSize(WRITER_STACK_BYTES, Logger.writerThreadMain, .{ logger, batch_buf });

        return logger;
    }

    pub fn deinit(self: *Logger) void {
        self.async.mutex.lockUncancelable(self.io);
        self.async.stopping = true;
        self.async.not_empty.broadcast(self.io);
        self.async.mutex.unlock(self.io);

        if (self.async.thread) |t| t.join();

        if (self.file != null) {
            // The queue has stopped, so write the final message synchronously.
            self.syncInfo("关闭日志文件", .{});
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
        const dropped = Queue.takeDroppedSummary(self);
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

    fn writerThreadMain(self: *Logger, batch_buf: []u8) void {
        defer self.allocator.free(batch_buf);
        var batch_len: usize = 0;

        // Bound flush latency even when traffic cannot fill a batch.
        var last_flush_ns: u64 = platform.compat.time.monotonicNs();

        var item: AsyncItem = undefined;
        while (true) {
            const poll = if (batch_len == 0) Queue.pop(self, &item) else Queue.tryPop(self, &item);
            self.appendDroppedSummary(batch_buf[0..], &batch_len, &last_flush_ns);

            if (!poll.has_item) {
                if (poll.stopping and poll.remaining_count == 0) break;

                if (batch_len != 0) {
                    self.flushBatch(batch_buf[0..batch_len]);
                    batch_len = 0;
                    last_flush_ns = platform.compat.time.monotonicNs();
                }
                continue;
            }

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
                const elapsed_ns_opt = self.request_timing.getOrInitElapsedNs(self.allocator, req_slice, item.now_ns);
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

            if ((batch_len + line.len) > batch_buf.len) {
                const now = platform.compat.time.monotonicNs();
                self.flushBatch(batch_buf[0..batch_len]);
                batch_len = 0;
                last_flush_ns = now;
            }

            @memcpy(batch_buf[batch_len .. batch_len + line.len], line);
            batch_len += line.len;

            const now = platform.compat.time.monotonicNs();
            if (poll.remaining_count == 0 or elapsedSinceNs(now, last_flush_ns) >= FLUSH_MAX_LATENCY_NS) {
                self.flushBatch(batch_buf[0..batch_len]);
                batch_len = 0;
                last_flush_ns = now;
            }
        }

        if (batch_len != 0) self.flushBatch(batch_buf[0..batch_len]);
    }

    fn tryReopenFileSink(self: *Logger, now_ns: u64) bool {
        const path = self.output_path orelse return false;
        _ = logger_rotation.openForAppend(self, path) catch {
            self.reopen_backoff_until_ns = now_ns + REOPEN_BACKOFF_NS;
            return false;
        };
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

    fn syncInfo(self: *Logger, comptime fmt: []const u8, args: anytype) void {
        if (@backingInt(Level.info) < @backingInt(self.level)) return;
        self.prefix_cache.refreshIfNeeded();
        var msg_buf: [MAX_MESSAGE_BYTES]u8 = undefined;
        const msg = logger_message.formatMessage(MAX_MESSAGE_BYTES, &msg_buf, fmt, args);
        var line_buf: [8192]u8 = undefined;
        const line = std.mem.print(&line_buf, "{s} [" ++ SCOPE ++ "] [INFO ] {s}\n", .{
            self.prefix_cache.buf[0..self.prefix_cache.len], msg,
        }) catch return;
        self.flushBatch(line);
    }

    fn logInternal(self: *Logger, level: Level, scope: []const u8, request_id: []const u8, comptime fmt: []const u8, args: anytype) void {
        if (@backingInt(level) < @backingInt(self.level)) return;

        var msg_buf: [MAX_MESSAGE_BYTES]u8 = undefined;
        const msg = logger_message.formatMessage(MAX_MESSAGE_BYTES, &msg_buf, fmt, args);

        var rid: [8]u8 = @splat(0);
        if (request_id.len >= 8) {
            @memcpy(rid[0..8], request_id[0..8]);
        }

        Queue.enqueue(self, level, scope, request_id.len >= 8, rid, platform.compat.time.monotonicNs(), msg);
    }

    pub fn debug(self: *Logger, scope: []const u8, comptime fmt: []const u8, args: anytype) void {
        self.logInternal(.debug, scope, "", fmt, args);
    }

    pub fn info(self: *Logger, scope: []const u8, comptime fmt: []const u8, args: anytype) void {
        self.logInternal(.info, scope, "", fmt, args);
    }

    pub fn warn(self: *Logger, scope: []const u8, comptime fmt: []const u8, args: anytype) void {
        self.logInternal(.warn, scope, "", fmt, args);
    }

    pub fn err(self: *Logger, scope: []const u8, comptime fmt: []const u8, args: anytype) void {
        self.logInternal(.err, scope, "", fmt, args);
    }

    pub fn debugWithId(self: *Logger, scope: []const u8, request_id: []const u8, comptime fmt: []const u8, args: anytype) void {
        self.logInternal(.debug, scope, request_id, fmt, args);
    }

    pub fn infoWithId(self: *Logger, scope: []const u8, request_id: []const u8, comptime fmt: []const u8, args: anytype) void {
        self.logInternal(.info, scope, request_id, fmt, args);
    }

    pub fn warnWithId(self: *Logger, scope: []const u8, request_id: []const u8, comptime fmt: []const u8, args: anytype) void {
        self.logInternal(.warn, scope, request_id, fmt, args);
    }

    pub fn errWithId(self: *Logger, scope: []const u8, request_id: []const u8, comptime fmt: []const u8, args: anytype) void {
        self.logInternal(.err, scope, request_id, fmt, args);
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
