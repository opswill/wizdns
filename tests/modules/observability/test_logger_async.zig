// Observability logger async tests.

const std = @import("std");
const wizdns = @import("wizdns");

const logger_mod = wizdns.observability.logger;
const logger_async = wizdns.internals.observability.logger_async;
const compat_fs = wizdns.platform.compat.fs;

const tmpdir = @import("../../support/core/tmpdir.zig");

fn testWritesFileAndFlushes() !void {
    var t = tmpdir.Tmp.init();
    defer t.deinit();

    var threaded: std.Io.Threaded = .init(std.heap.smp_allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();

    const log_path = try t.pathAlloc(std.testing.allocator, "async.log");
    defer std.testing.allocator.free(log_path);

    const test_logger = try logger_mod.Logger.init(io, std.heap.page_allocator, .debug, log_path, null);

    const ThreadArgs = struct {
        idx: usize,
        logger: *logger_mod.Logger,
    };

    const worker = struct {
        fn run(args: ThreadArgs) void {
            var rid: [8]u8 = undefined;
            wizdns.observability.logger.generateRequestId(&rid);

            var i: usize = 0;
            while (i < 20) : (i += 1) {
                args.logger.info("test.logger", "worker={d} i={d}", .{ args.idx, i });
                args.logger.debugWithId("test.logger", rid[0..], "with-id worker={d} i={d}", .{ args.idx, i });
            }
        }
    }.run;

    {
        defer test_logger.deinit();
        var threads: [4]std.Thread = undefined;
        var started: usize = 0;
        defer for (threads[0..started]) |thread| thread.join();
        for (&threads, 0..) |*th, i| {
            th.* = try std.Thread.spawn(.{}, worker, .{ThreadArgs{ .idx = i, .logger = test_logger }});
            started += 1;
        }
    }

    var f = try std.Io.Dir.cwd().openFile(io, log_path, .{ .mode = .read_only, .allow_directory = false });
    defer f.close(io);

    const st = try f.stat(io);
    const size: usize = @intCast(st.size);
    try std.testing.expect(size > 0);

    const buf = try std.testing.allocator.alloc(u8, size);
    defer std.testing.allocator.free(buf);

    const got = try f.readPositionalAll(io, buf, 0);
    const data = buf[0..got];

    const prefix_end = std.mem.findScalar(u8, data, ']') orelse return error.TestUnexpectedResult;
    const prefix = data[0 .. prefix_end + 1];
    try std.testing.expect(prefix.len >= 7);
    try std.testing.expect(prefix[0] == '[');
    try std.testing.expect(prefix[prefix.len - 1] == ']');
    try std.testing.expect(std.mem.find(u8, prefix, "UTC") == null);
    try std.testing.expect(prefix[prefix.len - 7] == '+' or prefix[prefix.len - 7] == '-');
    try std.testing.expect(prefix[prefix.len - 4] == ':');

    for (0..4) |worker_index| {
        for (0..20) |iteration| {
            var message_buffer: [128]u8 = undefined;
            const info = try std.mem.print(&message_buffer, "[test.logger] [INFO ] worker={d} i={d}\n", .{ worker_index, iteration });
            try std.testing.expectEqual(@as(usize, 1), std.mem.count(u8, data, info));
            const with_id = try std.mem.print(&message_buffer, "] with-id worker={d} i={d}\n", .{ worker_index, iteration });
            try std.testing.expectEqual(@as(usize, 1), std.mem.count(u8, data, with_id));
        }
    }
}

fn testEscapesControlBytes() !void {
    var t = tmpdir.Tmp.init();
    defer t.deinit();

    var threaded: std.Io.Threaded = .init(std.heap.smp_allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    const log_path = try t.pathAlloc(std.testing.allocator, "sanitize.log");
    defer std.testing.allocator.free(log_path);

    const test_logger = try logger_mod.Logger.init(io, std.heap.page_allocator, .debug, log_path, null);

    const payload = [_]u8{ 'a', 0, 'b', 0x01, 'c' };
    test_logger.info("test.logger", "payload={s}", .{payload[0..]});
    const long_payload = @as([(logger_mod.Logger.MAX_MESSAGE_BYTES + 128)]u8, @splat('x'));
    test_logger.info("test.logger", "long={s}", .{long_payload[0..]});
    test_logger.deinit();

    var f = try std.Io.Dir.cwd().openFile(io, log_path, .{ .mode = .read_only, .allow_directory = false });
    defer f.close(io);

    const st = try f.stat(io);
    const size: usize = @intCast(st.size);
    const buf = try std.testing.allocator.alloc(u8, size);
    defer std.testing.allocator.free(buf);
    const got = try f.readPositionalAll(io, buf, 0);
    const data = buf[0..got];

    try std.testing.expect(std.mem.findScalar(u8, data, 0) == null);
    try std.testing.expect(std.mem.find(u8, data, "\\0") != null);
    try std.testing.expect(std.mem.find(u8, data, "\\x01") != null);
    try std.testing.expect(std.mem.find(u8, data, "long=xxxxxxxx") != null);
}

test "observability.logger: elapsed helper tolerates clock rollback" {
    try std.testing.expectEqual(@as(u64, 0), logger_mod.elapsedSinceNs(100, 101));
    try std.testing.expectEqual(@as(u64, 0), logger_mod.elapsedSinceNs(100, 100));
    try std.testing.expectEqual(@as(u64, 25), logger_mod.elapsedSinceNs(125, 100));
}

test "observability.logger async: low priority pressure preserves warn and error capacity" {
    const TestLevel = enum { debug, info, warn, err };
    const AsyncTypes = logger_async.Types(TestLevel, 32);
    const TestLogger = struct {
        pub const MAX_MESSAGE_BYTES = 32;
        pub const AsyncItem = AsyncTypes.Item;
        pub const QueuePollResult = AsyncTypes.QueuePollResult;
        pub const DroppedSummary = AsyncTypes.DroppedSummary;

        io: std.Io,
        async: AsyncTypes.State = .{},
    };
    const Handler = logger_async.Handler(TestLogger, TestLevel);

    var logger = TestLogger{ .io = std.testing.io };
    try logger.async.init(std.testing.allocator, 16);
    defer logger.async.deinit(std.testing.allocator);

    for (0..14) |_| {
        Handler.enqueue(&logger, .info, "test.logger", false, @as([8]u8, @splat(0)), 0, "queued");
    }
    Handler.enqueue(&logger, .info, "test.logger", false, @as([8]u8, @splat(0)), 0, "dropped");
    Handler.enqueue(&logger, .warn, "test.logger", false, @as([8]u8, @splat(0)), 0, "warn");
    Handler.enqueue(&logger, .err, "test.logger", false, @as([8]u8, @splat(0)), 0, "error");
    Handler.enqueue(&logger, .warn, "test.logger", false, @as([8]u8, @splat(0)), 0, "dropped warn");
    Handler.enqueue(&logger, .err, "test.logger", false, @as([8]u8, @splat(0)), 0, "dropped error");

    const dropped = Handler.takeDroppedSummary(&logger);
    try std.testing.expectEqual(@as(usize, 1), dropped.info);
    try std.testing.expectEqual(@as(usize, 1), dropped.warn);
    try std.testing.expectEqual(@as(usize, 1), dropped.err);
    try std.testing.expectEqual(@as(usize, 16), logger.async.count);

    var item: TestLogger.AsyncItem = undefined;
    for (0..14) |_| {
        const poll = Handler.tryPop(&logger, &item);
        try std.testing.expect(poll.has_item);
        try std.testing.expectEqual(TestLevel.info, item.level);
    }
    _ = Handler.tryPop(&logger, &item);
    try std.testing.expectEqual(TestLevel.warn, item.level);
    _ = Handler.tryPop(&logger, &item);
    try std.testing.expectEqual(TestLevel.err, item.level);
}

test "observability.logger async: rejects zero queue capacity" {
    const AsyncTypes = logger_async.Types(enum { info }, 32);
    var state: AsyncTypes.State = .{};
    try std.testing.expectError(error.InvalidQueueCapacity, state.init(std.testing.allocator, 0));
}

test "observability.logger async: queue owns dynamic scope" {
    const TestLevel = enum { debug, info, warn, err };
    const AsyncTypes = logger_async.Types(TestLevel, 32);
    const TestLogger = struct {
        pub const MAX_MESSAGE_BYTES = 32;
        pub const AsyncItem = AsyncTypes.Item;
        pub const QueuePollResult = AsyncTypes.QueuePollResult;
        pub const DroppedSummary = AsyncTypes.DroppedSummary;

        io: std.Io,
        async: AsyncTypes.State = .{},
    };
    const Handler = logger_async.Handler(TestLogger, TestLevel);

    var logger = TestLogger{ .io = std.testing.io };
    try logger.async.init(std.testing.allocator, 2);
    defer logger.async.deinit(std.testing.allocator);

    var scope = [_]u8{ 'd', 'y', 'n', 'a', 'm', 'i', 'c' };
    Handler.enqueue(&logger, .info, &scope, false, @as([8]u8, @splat(0)), 0, "queued");
    @memset(&scope, 'x');

    var item: TestLogger.AsyncItem = undefined;
    try std.testing.expect(Handler.tryPop(&logger, &item).has_item);
    try std.testing.expectEqualStrings("dynamic", item.scope());
}

fn initFileLogger(allocator: std.mem.Allocator, io: std.Io, path: []const u8) !void {
    const logger = try logger_mod.Logger.init(io, allocator, .info, path, null);
    logger.deinit();
}

test "observability.logger async: file logger rolls back every initialization allocation failure" {
    var t = tmpdir.Tmp.init();
    defer t.deinit();

    var threaded: std.Io.Threaded = .init(std.heap.smp_allocator, .{});
    defer threaded.deinit();
    const log_path = try t.pathAlloc(std.testing.allocator, "init-oom.log");
    defer std.testing.allocator.free(log_path);

    try std.testing.checkAllAllocationFailures(std.testing.allocator, initFileLogger, .{ threaded.io(), log_path });
}

fn testSnapshotTracksQueue() !void {
    var t = tmpdir.Tmp.init();
    defer t.deinit();

    var threaded: std.Io.Threaded = .init(std.heap.smp_allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    const log_path = try t.pathAlloc(std.testing.allocator, "stats.log");
    defer std.testing.allocator.free(log_path);

    const test_logger = try logger_mod.Logger.init(io, std.heap.page_allocator, .debug, log_path, null);
    defer test_logger.deinit();

    test_logger.info("test.logger", "stats one", .{});

    const stats = test_logger.snapshotStats();
    try std.testing.expect(stats.enabled);
    try std.testing.expect(stats.queue_capacity > 0);
    try std.testing.expect(stats.queue_high_water > 0);
    try std.testing.expect(stats.queue_slot_bytes <= 2304);
    try std.testing.expectEqual(@as(u64, @intCast(stats.queue_capacity * stats.queue_slot_bytes)), stats.queue_bytes);
}

fn forceLogRotation(io: std.Io, log_path: []const u8, max_files: usize) !void {
    const test_logger = try logger_mod.Logger.init(io, std.heap.page_allocator, .debug, log_path, .{
        .max_size_mb = 1,
        .max_files = max_files,
    });
    test_logger.file_pos = 1024 * 1024;
    test_logger.info("test.logger", "rotate", .{});
    test_logger.deinit();
}

fn listLogArchives(io: std.Io, allocator: std.mem.Allocator, log_path: []const u8) ![][]u8 {
    const dir_path = std.Io.Dir.path.dirname(log_path) orelse ".";
    const prefix = try allocator.print("{s}.", .{std.Io.Dir.path.basename(log_path)});
    defer allocator.free(prefix);
    return compat_fs.listFilePathsMatchingAlloc(io, allocator, dir_path, prefix, ".gz");
}

fn freePaths(allocator: std.mem.Allocator, paths: [][]u8) void {
    for (paths) |path| allocator.free(path);
    allocator.free(paths);
}

test "logger rotation: retention orders archive sequences numerically" {
    var t = tmpdir.Tmp.init();
    defer t.deinit();
    var threaded: std.Io.Threaded = .init(std.heap.smp_allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    const names = [_][]const u8{
        "rotate.log.20260101-000000-999.gz",
        "rotate.log.20260101-000000-1000.gz",
        "rotate.log.20260101-000000-1001.gz",
    };
    for (names) |name| try tmpdir.writeFile(t.dir(), name, "archive");
    const log_path = try t.pathAlloc(std.testing.allocator, "rotate.log");
    defer std.testing.allocator.free(log_path);
    const instance = try logger_mod.Logger.init(io, std.testing.allocator, .err, log_path, .{ .max_size_mb = 1, .max_files = 2 });
    instance.deinit();
    const archives = try listLogArchives(io, std.testing.allocator, log_path);
    defer freePaths(std.testing.allocator, archives);
    try std.testing.expectEqual(@as(usize, 2), archives.len);
    for (archives) |path| {
        const name = std.Io.Dir.path.basename(path);
        try std.testing.expect(std.mem.eql(u8, name, names[1]) or std.mem.eql(u8, name, names[2]));
    }
}

test "logger rotation: restart preserves unique archives and max_files" {
    var t = tmpdir.Tmp.init();
    defer t.deinit();

    var threaded: std.Io.Threaded = .init(std.heap.smp_allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    const log_path = try t.pathAlloc(std.testing.allocator, "rotate.log");
    defer std.testing.allocator.free(log_path);

    try forceLogRotation(io, log_path, 2);
    var archives = try listLogArchives(io, std.testing.allocator, log_path);
    try std.testing.expectEqual(@as(usize, 1), archives.len);
    const archive_name = std.Io.Dir.path.basename(archives[0]);
    const expected_name_len = "rotate.log.".len + "YYYYMMDD-HHMMSS-001".len + ".gz".len;
    try std.testing.expectEqual(expected_name_len, archive_name.len);
    const first_archive = try std.testing.allocator.dupe(u8, archives[0]);
    defer std.testing.allocator.free(first_archive);
    freePaths(std.testing.allocator, archives);

    try forceLogRotation(io, log_path, 2);
    archives = try listLogArchives(io, std.testing.allocator, log_path);
    try std.testing.expectEqual(@as(usize, 2), archives.len);
    freePaths(std.testing.allocator, archives);

    try forceLogRotation(io, log_path, 2);
    archives = try listLogArchives(io, std.testing.allocator, log_path);
    defer freePaths(std.testing.allocator, archives);
    try std.testing.expectEqual(@as(usize, 2), archives.len);
    for (archives) |path| {
        try std.testing.expect(!std.mem.eql(u8, path, first_archive));
    }
}

test "logger rotation: daily restart archives the previous day's active log" {
    var t = tmpdir.Tmp.init();
    defer t.deinit();

    var threaded: std.Io.Threaded = .init(std.heap.smp_allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    const log_path = try t.pathAlloc(std.testing.allocator, "daily.log");
    defer std.testing.allocator.free(log_path);

    var old_log = try compat_fs.createFile(io, log_path, .{ .truncate = true, .read = true });
    try old_log.writePositionalAll(io, "previous day\n", 0);
    const old_mtime = std.Io.Clock.real.now(io).subDuration(.fromSeconds(2 * std.time.s_per_day));
    try old_log.setTimestamps(io, .{ .modify_timestamp = .{ .new = old_mtime } });
    old_log.close(io);

    const test_logger = try logger_mod.Logger.init(io, std.heap.page_allocator, .debug, log_path, .{ .daily = true });
    test_logger.deinit();

    const archives = try listLogArchives(io, std.testing.allocator, log_path);
    defer freePaths(std.testing.allocator, archives);
    try std.testing.expectEqual(@as(usize, 1), archives.len);
}

test "logger rotation: oversized file position cannot overflow size check" {
    var t = tmpdir.Tmp.init();
    defer t.deinit();

    var threaded: std.Io.Threaded = .init(std.heap.smp_allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    const log_path = try t.pathAlloc(std.testing.allocator, "overflow.log");
    defer std.testing.allocator.free(log_path);

    const test_logger = try logger_mod.Logger.init(io, std.heap.page_allocator, .debug, log_path, .{ .max_size_mb = 1 });
    test_logger.file_pos = std.math.maxInt(u64);
    test_logger.info("test.logger", "rotate", .{});
    test_logger.deinit();

    const archives = try listLogArchives(io, std.testing.allocator, log_path);
    defer freePaths(std.testing.allocator, archives);
    try std.testing.expectEqual(@as(usize, 1), archives.len);
}

test "logger rotation: retention ignores unrelated prefixed gzip files" {
    var t = tmpdir.Tmp.init();
    defer t.deinit();

    var threaded: std.Io.Threaded = .init(std.heap.smp_allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    const log_path = try t.pathAlloc(std.testing.allocator, "rotate.log");
    defer std.testing.allocator.free(log_path);
    const unrelated_path = try t.pathAlloc(std.testing.allocator, "rotate.log.00000000.gz");
    defer std.testing.allocator.free(unrelated_path);
    const legacy_path = try t.pathAlloc(std.testing.allocator, "rotate.log.2026-08-28_00-00-08.00000284308517522253.001.03870624922036301613.archive.gz");
    defer std.testing.allocator.free(legacy_path);
    const previous_path = try t.pathAlloc(std.testing.allocator, "rotate.log.20260901-000028.0002546ffc2d10fd.archive.gz");
    defer std.testing.allocator.free(previous_path);

    var unrelated = try compat_fs.createFile(io, unrelated_path, .{ .truncate = true, .read = false });
    unrelated.close(io);
    var legacy = try compat_fs.createFile(io, legacy_path, .{ .truncate = true, .read = false });
    legacy.close(io);
    var previous = try compat_fs.createFile(io, previous_path, .{ .truncate = true, .read = false });
    previous.close(io);

    try forceLogRotation(io, log_path, 1);

    var preserved = try compat_fs.openFile(io, unrelated_path, .{ .mode = .read_only, .allow_directory = false });
    preserved.close(io);
    try std.testing.expectError(error.FileNotFound, compat_fs.openFile(io, legacy_path, .{ .mode = .read_only, .allow_directory = false }));
    try std.testing.expectError(error.FileNotFound, compat_fs.openFile(io, previous_path, .{ .mode = .read_only, .allow_directory = false }));
}

test "logger async: file output and queue accounting" {
    try testWritesFileAndFlushes();
    try testEscapesControlBytes();
    try testSnapshotTracksQueue();
}
