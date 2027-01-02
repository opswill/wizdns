// Supervised test runner with clear PASS/SKIP/FAIL output, process-scope disposal, deadline enforcement and failure log capture.
const std = @import("std");
const builtin = @import("builtin");
const options = @import("test_limits");
const process_scope = @import("process_scope");
const ProcessScope = process_scope.ProcessScope;

pub const Elapsed = struct {
    ms: u64,

    pub fn format(self: Elapsed, writer: *std.Io.Writer) std.Io.Writer.Error!void {
        if (self.ms >= 3_600_000) try writer.print("{d}h ", .{self.ms / 3_600_000});
        if (self.ms >= 60_000) try writer.print("{d}m ", .{self.ms / 60_000 % 60});
        if (self.ms >= 1_000) try writer.print("{d}s ", .{self.ms / 1_000 % 60});
        try writer.print("{d}ms", .{self.ms % 1_000});
    }
};

pub const std_options: std.Options = .{
    .logFn = log,
};

var error_log_counter: std.atomic.Value(usize) = .init(0);
var in_test: bool = false;
var skip_reason_buf: [512]u8 = undefined;
var skip_reason_len: usize = 0;
var active_tmp_dirs: std.ArrayList([]u8) = .empty;

const FailureRecord = struct {
    index: usize,
    name: []const u8,
    reason: []u8,
    tmp_path: ?[]u8,
};

pub fn setSkipReason(reason: []const u8) void {
    const n = @min(reason.len, skip_reason_buf.len);
    @memcpy(skip_reason_buf[0..n], reason[0..n]);
    skip_reason_len = n;
}

pub fn registerTmpDir(path: []const u8) bool {
    if (!in_test) return false;
    const copy = std.heap.page_allocator.dupe(u8, path) catch return false;
    active_tmp_dirs.append(std.heap.page_allocator, copy) catch {
        std.heap.page_allocator.free(copy);
        return false;
    };
    return true;
}

pub fn log(
    comptime message_level: std.log.Level,
    comptime scope: @EnumLiteral(),
    comptime format: []const u8,
    args: anytype,
) void {
    @disableInstrumentation();
    if (@backingInt(message_level) <= @backingInt(std.log.Level.err)) {
        _ = error_log_counter.fetchAdd(1, .monotonic);
    }
    if (@backingInt(message_level) <= @backingInt(std.testing.log_level)) {
        std.debug.print(
            "[" ++ @tagName(scope) ++ "] (" ++ @tagName(message_level) ++ "): " ++ format ++ "\n",
            args,
        );
    }
}

pub fn main(init: std.process.Init.Minimal) void {
    var threaded: std.Io.Threaded = .init(std.heap.page_allocator, .{});
    defer threaded.deinit();
    var arena = std.heap.ArenaAllocator.init(std.heap.page_allocator);
    defer arena.deinit();
    const io = threaded.io();
    const allocator = arena.allocator();

    const executable = std.process.executablePathAlloc(io, allocator) catch |err|
        std.debug.panic("test executable resolution failed: {t}", .{err});
    const owner = init.environ.getAlloc(allocator, "WIZDNS_TEST_RUNNER_CHILD") catch |err| switch (err) {
        error.EnvironmentVariableMissing => null,
        else => std.debug.panic("test runner identity unavailable: {t}", .{err}),
    };
    if (owner) |path| {
        if (std.mem.eql(u8, path, executable)) {
            const exit_code = runBody(init, io, allocator) catch |err|
                std.debug.panic("test runner body failed: {t}", .{err});
            std.process.exit(exit_code);
        }
    }

    const status = supervise(init, io, allocator, executable) catch |err|
        std.debug.panic("test supervisor failed: {t}", .{err});
    std.process.exit(status);
}

fn runBody(init: std.process.Init.Minimal, io: std.Io, allocator: std.mem.Allocator) !u8 {
    if (comptime options.init_winsock) {
        const winsock = @import("wizdns").platform.compat.winsock;
        winsock.init() catch |err| std.debug.panic("test networking initialization failed: {t}", .{err});
        defer winsock.deinit();
        return runBodyInner(init, io, allocator);
    }
    return runBodyInner(init, io, allocator);
}

fn runBodyInner(init: std.process.Init.Minimal, io: std.Io, allocator: std.mem.Allocator) !u8 {
    var body_init = init;
    const reader: ?std.Io.File = if (builtin.os.tag == .windows)
        null
    else
        try process_scope.adoptOwnerReader(try init.environ.getAlloc(allocator, "WIZDNS_TEST_RUNNER_OWNER_FD"));
    defer if (reader) |file| file.close(io);

    const capture_handle = init.environ.getAlloc(allocator, "WIZDNS_TEST_RUNNER_CAPTURE") catch |err| switch (err) {
        error.EnvironmentVariableMissing => null,
        else => return err,
    };
    var capture: ?process_scope.StderrCapture = if (capture_handle) |value| try process_scope.StderrCapture.adopt(io, value) else null;
    defer if (capture) |*c| c.deinit(io);

    body_init.environ = try process_scope.withoutInheritedEnvironmentVariables(
        allocator,
        init.environ,
        &.{ "WIZDNS_TEST_RUNNER_CHILD", "WIZDNS_TEST_RUNNER_OWNER_FD", "WIZDNS_TEST_RUNNER_CAPTURE" },
    );

    const capture_ptr: ?*process_scope.StderrCapture = if (capture) |*c| c else null;
    if (reader == null) return executeTests(body_init, io, allocator, capture_ptr);
    var monitor = try std.Io.concurrent(io, ownerClosed, .{ io, reader.? });
    defer monitor.cancel(io);
    return executeTests(body_init, io, allocator, capture_ptr);
}

fn executeTests(body_init: std.process.Init.Minimal, io: std.Io, allocator: std.mem.Allocator, capture: ?*process_scope.StderrCapture) !u8 {
    const args = try body_init.args.toSlice(allocator);
    var run_index: ?usize = null;
    var match_report: ?[]const u8 = null;
    var prior_match = false;
    var cli_filters: std.ArrayList([]const u8) = .empty;
    defer cli_filters.deinit(allocator);

    for (args[1..]) |arg| {
        if (std.mem.startsWith(u8, arg, "--run-index=")) {
            run_index = try std.fmt.parseUnsigned(usize, arg["--run-index=".len..], 10);
        } else if (std.mem.startsWith(u8, arg, "--filter=")) {
            try cli_filters.append(allocator, arg["--filter=".len..]);
        } else if (std.mem.startsWith(u8, arg, "--match-report=")) {
            match_report = arg["--match-report=".len..];
        } else if (std.mem.eql(u8, arg, "--prior-match=1")) {
            prior_match = true;
        } else if (std.mem.eql(u8, arg, "--prior-match=0")) {
            continue;
        } else if (std.mem.startsWith(u8, arg, "--seed=")) {
            std.testing.random_seed = try std.fmt.parseUnsigned(u32, arg["--seed=".len..], 0);
        } else {
            std.debug.print("unrecognized test runner argument: {s}\n", .{arg});
            return 2;
        }
    }

    const test_fns = builtin.test_functions;
    if (run_index) |idx| {
        if (idx >= test_fns.len) {
            std.debug.print("test index {d} out of range (total {d})\n", .{ idx, test_fns.len });
            return 2;
        }
        return runSingleIndex(body_init, io, test_fns[idx]);
    }

    const suite_name = if (@hasDecl(options, "suite_name")) options.suite_name else "tests";
    var selected: std.ArrayList(usize) = .empty;
    defer selected.deinit(allocator);
    for (test_fns, 0..) |test_fn, i| {
        if (matchesFilters(test_fn.name, cli_filters.items)) {
            try selected.append(allocator, i);
        }
    }

    if (match_report) |path| try std.Io.Dir.cwd().writeFile(io, .{
        .sub_path = path,
        .data = if (selected.items.len == 0) "0" else "1",
    });
    if (selected.items.len == 0) {
        std.debug.print("=== {s}: 0 tests matched ===\n", .{suite_name});
        return if (match_report != null or prior_match) 0 else 1;
    }

    std.debug.print("=== {s} ({d} {s}) ===\n", .{ suite_name, selected.items.len, if (selected.items.len == 1) "test" else "tests" });
    const suite_start = nowNs(io);

    var pass_count: usize = 0;
    var skip_count: usize = 0;
    var fail_count: usize = 0;
    var failures: std.ArrayList(FailureRecord) = .empty;
    defer failures.deinit(allocator);

    for (selected.items, 0..) |fn_idx, pos| {
        const test_fn = test_fns[fn_idx];
        const ord = pos + 1;

        std.testing.allocator_instance = .init(std.heap.page_allocator, .{
            .canary = 0xc3a701ba,
            .check_write_after_free = true,
        });
        std.testing.io_instance = .init(std.testing.allocator, .{
            .argv0 = .init(body_init.args),
            .environ = body_init.environ,
        });
        std.testing.log_level = .warn;
        std.testing.environ = body_init.environ;
        error_log_counter.store(0, .monotonic);
        skip_reason_len = 0;
        clearTmpDirs(io, true);

        std.debug.print("{d}/{d} {s} ... ", .{ ord, selected.items.len, test_fn.name });
        const start_ns = nowNs(io);
        if (capture) |c| c.begin(io);
        in_test = true;
        const result = test_fn.func();
        in_test = false;
        const elapsed_ms = elapsedMs(start_ns, nowNs(io));

        std.testing.io_instance.deinit();
        const leak_count = std.testing.allocator_instance.deinit();
        if (capture) |c| c.end();

        var err_val: ?anyerror = null;
        var skipped = false;
        if (result) |_| {} else |err| {
            if (err == error.SkipZigTest) {
                skipped = true;
            } else {
                err_val = err;
            }
        }

        const log_err_count = error_log_counter.load(.monotonic);
        const failed = (err_val != null) or (leak_count != 0) or (log_err_count != 0);
        if (!failed and !skipped) {
            pass_count += 1;
            std.debug.print("ok ({f})\n", .{Elapsed{ .ms = elapsed_ms }});
            if (capture) |c| c.reset(io);
            clearTmpDirs(io, true);
        } else if (!failed and skipped) {
            skip_count += 1;
            if (skip_reason_len != 0) {
                std.debug.print("SKIP ({s})\n", .{skip_reason_buf[0..skip_reason_len]});
            } else {
                std.debug.print("SKIP\n", .{});
            }
            if (capture) |c| c.reset(io);
            clearTmpDirs(io, true);
        } else {
            fail_count += 1;
            const reason = try formatFailureReason(allocator, err_val, leak_count, log_err_count);
            std.debug.print("FAIL ({s}, {f})\n", .{ reason, Elapsed{ .ms = elapsed_ms } });
            if (err_val != null) {
                if (@errorReturnTrace()) |trace| {
                    std.debug.dumpErrorReturnTrace(trace);
                }
            }
            if (leak_count != 0) {
                std.debug.print("  memory leak: {d} leaked allocation(s)\n", .{leak_count});
            }
            if (log_err_count != 0) {
                std.debug.print("  error logs: {d} std.log.err call(s)\n", .{log_err_count});
            }
            if (capture) |c| {
                c.dumpCaptured(io);
                c.reset(io);
            }
            var preserved_path: ?[]u8 = null;
            for (active_tmp_dirs.items) |dir_path| {
                if (preserved_path == null) {
                    preserved_path = try allocator.dupe(u8, dir_path);
                }
                std.debug.print("  preserved tmp: {s}\n", .{dir_path});
                dumpTmpLogs(io, dir_path);
            }
            clearTmpDirs(io, false);
            try failures.append(allocator, .{
                .index = ord,
                .name = test_fn.name,
                .reason = reason,
                .tmp_path = preserved_path,
            });
        }
    }

    const suite_ms = elapsedMs(suite_start, nowNs(io));
    std.debug.print(
        "=== {s}: {d} passed, {d} skipped, {d} failed ({d} total, {f}) ===\n",
        .{ suite_name, pass_count, skip_count, fail_count, selected.items.len, Elapsed{ .ms = suite_ms } },
    );

    if (failures.items.len != 0) {
        std.debug.print("Failed tests in {s}:\n", .{suite_name});
        for (failures.items) |item| {
            if (item.tmp_path) |tmp_path| {
                std.debug.print("  [FAIL] {d}/{d} {s}: {s} (tmp: {s})\n", .{
                    item.index,
                    selected.items.len,
                    item.name,
                    item.reason,
                    tmp_path,
                });
            } else {
                std.debug.print("  [FAIL] {d}/{d} {s}: {s}\n", .{
                    item.index,
                    selected.items.len,
                    item.name,
                    item.reason,
                });
            }
        }
        return 1;
    }
    return 0;
}

fn runSingleIndex(body_init: std.process.Init.Minimal, io: std.Io, test_fn: std.builtin.TestFn) u8 {
    std.testing.allocator_instance = .init(std.heap.page_allocator, .{
        .canary = 0xc3a701ba,
        .check_write_after_free = true,
    });
    std.testing.io_instance = .init(std.testing.allocator, .{
        .argv0 = .init(body_init.args),
        .environ = body_init.environ,
    });
    std.testing.log_level = .warn;
    std.testing.environ = body_init.environ;
    error_log_counter.store(0, .monotonic);

    in_test = true;
    const result = test_fn.func();
    in_test = false;

    std.testing.io_instance.deinit();
    const leak_count = std.testing.allocator_instance.deinit();
    clearTmpDirs(io, true);

    if (result) |_| {} else |err| switch (err) {
        error.SkipZigTest => {},
        else => {
            if (@errorReturnTrace()) |trace| std.debug.dumpErrorReturnTrace(trace);
            return 1;
        },
    }
    return if (leak_count != 0 or error_log_counter.load(.monotonic) != 0) 1 else 0;
}

fn matchesFilters(name: []const u8, filters: []const []const u8) bool {
    if (filters.len == 0) return true;
    for (filters) |filter| {
        if (std.mem.indexOf(u8, name, filter) != null) return true;
    }
    return false;
}

fn formatFailureReason(
    allocator: std.mem.Allocator,
    err_val: ?anyerror,
    leak_count: usize,
    logged_errors: usize,
) ![]u8 {
    var parts: std.ArrayList([]const u8) = .empty;
    defer parts.deinit(allocator);
    if (err_val) |err| try parts.append(allocator, try allocator.print("error.{t}", .{err}));
    if (leak_count != 0) try parts.append(allocator, try allocator.print("leaked {d}", .{leak_count}));
    if (logged_errors != 0) try parts.append(allocator, try allocator.print("{d} logged errors", .{logged_errors}));
    return std.mem.join(allocator, ", ", parts.items);
}

fn clearTmpDirs(io: std.Io, delete_on_disk: bool) void {
    for (active_tmp_dirs.items) |dir_path| {
        if (delete_on_disk) {
            std.Io.Dir.cwd().deleteTree(io, dir_path) catch {};
        }
        std.heap.page_allocator.free(dir_path);
    }
    active_tmp_dirs.clearRetainingCapacity();
}

fn dumpTmpLogs(io: std.Io, dir_path: []const u8) void {
    var dir = std.Io.Dir.cwd().openDir(io, dir_path, .{ .iterate = true }) catch return;
    defer dir.close(io);
    var iter = dir.iterate();
    const max_tail: usize = 16 * 1024;
    var buf: [max_tail]u8 = undefined;
    while (iter.next(io) catch null) |entry| {
        if (entry.kind != .file) continue;
        if (!std.mem.endsWith(u8, entry.name, ".log") and !std.mem.endsWith(u8, entry.name, ".trace")) continue;
        const file = dir.openFile(io, entry.name, .{}) catch continue;
        defer file.close(io);
        const stat = file.stat(io) catch continue;
        if (stat.size == 0) continue;
        const offset: u64 = if (stat.size > max_tail) stat.size - max_tail else 0;
        const n = file.readPositionalAll(io, &buf, offset) catch continue;
        if (n == 0) continue;
        if (offset > 0) {
            std.debug.print("  --- {s} (last {d} of {d} bytes) ---\n{s}\n", .{ entry.name, n, stat.size, buf[0..n] });
        } else {
            std.debug.print("  --- {s} ({d} bytes) ---\n{s}\n", .{ entry.name, n, buf[0..n] });
        }
    }
}

fn nowNs(io: std.Io) i96 {
    return std.Io.Clock.awake.now(io).toNanoseconds();
}

fn elapsedMs(start_ns: i96, end_ns: i96) u64 {
    if (end_ns <= start_ns) return 0;
    return @intCast(@divTrunc(end_ns - start_ns, std.time.ns_per_ms));
}

fn ownerClosed(io: std.Io, reader: std.Io.File) void {
    var byte: [1]u8 = undefined;
    _ = reader.readStreaming(io, &.{&byte}) catch |err| switch (err) {
        error.Canceled => return,
        error.EndOfStream => {},
        else => std.debug.print("test owner pipe failed: {t}\n", .{err}),
    };
    process_scope.terminateCurrentGroup() catch |err| std.debug.panic("test owner cleanup failed: {t}", .{err});
}

fn supervise(init: std.process.Init.Minimal, io: std.Io, allocator: std.mem.Allocator, executable: []const u8) !u8 {
    var environment = try init.environ.createMap(allocator);
    try environment.put("WIZDNS_TEST_RUNNER_CHILD", executable);

    const args = try init.args.toSlice(allocator);
    const argv = try allocator.dupe([]const u8, args);
    argv[0] = executable;

    var single_index = false;
    for (args[1..]) |arg| {
        if (std.mem.startsWith(u8, arg, "--run-index=")) {
            single_index = true;
            break;
        }
    }

    var capture: ?process_scope.CaptureFile = if (single_index) null else try process_scope.CaptureFile.create(io, allocator, resolveTempBase(allocator, init.environ));
    defer if (capture) |*c| c.deinit(io, allocator);
    if (capture) |c| try environment.put("WIZDNS_TEST_RUNNER_CAPTURE", try c.handleText(allocator));

    const owner_pipe: ?process_scope.OwnerPipe = if (builtin.os.tag == .windows) null else try .init(io);
    defer if (owner_pipe) |pipe| pipe.deinit(io);
    if (owner_pipe) |pipe| {
        try environment.put("WIZDNS_TEST_RUNNER_OWNER_FD", try allocator.print("{d}", .{pipe.reader.handle}));
    }

    var inherited: [2]std.Io.File = undefined;
    var inherited_len: usize = 0;
    if (owner_pipe) |pipe| {
        inherited[inherited_len] = pipe.reader;
        inherited_len += 1;
    }
    if (capture) |c| {
        inherited[inherited_len] = c.file;
        inherited_len += 1;
    }

    var expired = std.atomic.Value(bool).init(false);
    const term = blk: {
        var scope = try ProcessScope.spawn(io, .{
            .argv = argv,
            .environ_map = &environment,
            .inherit_files = inherited[0..inherited_len],
        });
        defer scope.deinit(io) catch |err| std.debug.panic("test process scope cleanup failed: {t}", .{err});

        var deadline = try std.Io.concurrent(io, expire, .{ io, &scope, &expired });
        defer deadline.cancel(io);
        break :blk try scope.child.wait(io);
    };

    // A panic, crash or deadline kill while stderr was captured leaves the output in the capture file.
    if (capture) |c| {
        if (expired.load(.acquire) or term != .exited or term.exited != 0) {
            process_scope.dumpFileTail(io, c.file, "captured stderr");
        }
    }

    if (expired.load(.acquire)) return 1;
    return switch (term) {
        .exited => |code| code,
        .signal => |signal| blk: {
            std.debug.print("test runner terminated by signal {t}\n", .{signal});
            break :blk std.math.cast(u8, 128 + @as(u32, @backingInt(signal))) orelse 1;
        },
        else => 1,
    };
}

fn resolveTempBase(allocator: std.mem.Allocator, environment: std.process.Environ) []const u8 {
    if (environment.getAlloc(allocator, "WIZDNS_TEST_TMPDIR") catch null) |val| {
        if (val.len != 0) return val;
    }
    if (builtin.os.tag == .windows) {
        for ([_][]const u8{ "TEMP", "TMP" }) |key| {
            if (environment.getAlloc(allocator, key) catch null) |val| {
                if (val.len != 0) return val;
            }
        }
        return ".";
    }
    if (environment.getAlloc(allocator, "TMPDIR") catch null) |val| {
        if (val.len != 0) return val;
    }
    return "/tmp";
}

fn expire(io: std.Io, scope: *const ProcessScope, expired: *std.atomic.Value(bool)) void {
    std.Io.sleep(io, .fromSeconds(options.timeout_seconds), .awake) catch return;
    expired.store(true, .release);
    std.debug.print("\ntest suite exceeded {d}s deadline\n", .{options.timeout_seconds});
    scope.terminate() catch |err| std.debug.panic("test deadline cleanup failed: {t}", .{err});
}
