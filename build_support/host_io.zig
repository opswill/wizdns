// Shared filesystem and subprocess operations for host-side build tools.
const std = @import("std");
const builtin = @import("builtin");

pub const Context = struct {
    allocator: std.mem.Allocator,
    io: std.Io,
    env: *std.process.Environ.Map,

    pub fn init(process: std.process.Init) Context {
        return .{ .allocator = process.arena.allocator(), .io = process.io, .env = process.environ_map };
    }

    pub fn print(self: Context, comptime format: []const u8, args: anytype) ![]const u8 {
        return self.allocator.print(format, args);
    }

    pub fn read(self: Context, path: []const u8) ![]u8 {
        return std.Io.Dir.cwd().readFileAlloc(self.io, path, self.allocator, .limited(64 * 1024 * 1024));
    }

    pub fn write(self: Context, path: []const u8, data: []const u8) !void {
        if (std.Io.Dir.path.dirname(path)) |parent| try std.Io.Dir.cwd().createDirPath(self.io, parent);
        var file = try std.Io.Dir.cwd().createFileAtomic(self.io, path, .{ .replace = true });
        defer file.deinit(self.io);
        var writer = file.file.writer(self.io, &.{});
        try writer.interface.writeAll(data);
        try file.replace(self.io);
    }

    pub fn exists(self: Context, path: []const u8) !bool {
        std.Io.Dir.cwd().access(self.io, path, .{}) catch |err| switch (err) {
            error.FileNotFound => return false,
            else => return err,
        };
        return true;
    }

    pub fn run(self: Context, argv: []const []const u8) !void {
        const result = try spawnCollect(self.allocator, self.io, self.env, argv, .inherit, 16 * 1024 * 1024);
        if (result.term == .exited and result.term.exited == 0) return;
        std.debug.print("Command failed ({any}): {s}\n", .{ result.term, argv[0] });
        if (result.stderr.len != 0) printTail("stderr", result.stderr);
        if (result.stdout.len != 0) printTail("stdout", result.stdout);
        return error.CommandFailed;
    }

    pub fn capture(self: Context, argv: []const []const u8) ![]const u8 {
        const result = try spawnCollect(self.allocator, self.io, self.env, argv, .ignore, 64 * 1024 * 1024);
        if (result.term != .exited or result.term.exited != 0) return error.CommandFailed;
        return std.mem.trim(u8, result.stdout, " \t\r\n");
    }

    pub fn copyTree(self: Context, source: []const u8, dest: []const u8) !void {
        const cwd = std.Io.Dir.cwd();
        try cwd.createDirPath(self.io, dest);
        var dir = try cwd.openDir(self.io, source, .{ .iterate = true });
        defer dir.close(self.io);
        var iter = dir.iterate();
        while (try iter.next(self.io)) |entry| {
            const src = try self.print("{s}/{s}", .{ source, entry.name });
            const dst = try self.print("{s}/{s}", .{ dest, entry.name });
            switch (entry.kind) {
                .file => try cwd.copyFile(src, cwd, dst, self.io, .{}),
                .directory => try self.copyTree(src, dst),
                else => return error.UnsupportedCopyEntry,
            }
        }
    }
};

fn drainPipe(allocator: std.mem.Allocator, io: std.Io, file: std.Io.File, max_bytes: usize) ![]u8 {
    var reader_buf: [8192]u8 = undefined;
    var reader = file.readerStreaming(io, &reader_buf);
    return reader.interface.allocRemaining(allocator, .limited(max_bytes));
}

fn spawnCollect(
    allocator: std.mem.Allocator,
    io: std.Io,
    env: *std.process.Environ.Map,
    argv: []const []const u8,
    stdin: std.process.SpawnOptions.StdIo,
    stdout_limit: usize,
) !std.process.RunResult {
    var child = try std.process.spawn(io, .{
        .argv = argv,
        .environ_map = env,
        .stdin = stdin,
        .stdout = .pipe,
        .stderr = .pipe,
    });
    errdefer child.kill(io);

    var stdout_future = try std.Io.concurrent(io, drainPipe, .{ allocator, io, child.stdout.?, stdout_limit });
    errdefer _ = stdout_future.cancel(io) catch {};
    var stderr_future = try std.Io.concurrent(io, drainPipe, .{ allocator, io, child.stderr.?, 16 * 1024 * 1024 });
    errdefer _ = stderr_future.cancel(io) catch {};

    const stdout = try stdout_future.await(io);
    const stderr = try stderr_future.await(io);
    const term = try child.wait(io);
    return .{ .term = term, .stdout = stdout, .stderr = stderr };
}

fn printTail(label: []const u8, bytes: []const u8) void {
    const max_bytes: usize = 32 * 1024;
    var start: usize = if (bytes.len > max_bytes) bytes.len - max_bytes else 0;
    while (start < bytes.len and bytes[start] & 0xc0 == 0x80) start += 1;
    std.debug.print("--- {s} ({d}..{d} / {d} bytes) ---\n{s}\n", .{ label, start, bytes.len, bytes.len, bytes[start..] });
}

pub fn tempDir(env: *const std.process.Environ.Map) ![]const u8 {
    if (builtin.os.tag == .windows) {
        if (env.get("TEMP")) |v| if (v.len != 0) return v;
        if (env.get("TMP")) |v| if (v.len != 0) return v;
        return error.MissingTemporaryDirectory;
    }
    if (env.get("TMPDIR")) |v| if (v.len != 0) return v;
    return "/tmp";
}

pub fn findExecutableOnPath(io: std.Io, allocator: std.mem.Allocator, env: *const std.process.Environ.Map, name: []const u8) !?[]const u8 {
    var paths = std.mem.tokenizeScalar(u8, env.get("PATH") orelse return null, std.Io.Dir.path.delimiter);
    while (paths.next()) |dir| {
        const path = try std.Io.Dir.path.join(allocator, &.{ dir, name });
        if (try isExecutable(io, path)) return path;
        if (builtin.os.tag == .windows) {
            var extensions = std.mem.tokenizeScalar(u8, env.get("PATHEXT") orelse continue, ';');
            while (extensions.next()) |ext| {
                const supported = inline for (@typeInfo(std.process.WindowsExtension).@"enum".field_names) |field_name| {
                    if (std.ascii.eqlIgnoreCase(ext, "." ++ field_name)) break true;
                } else false;
                if (!supported) continue;
                const extended = try allocator.print("{s}{s}", .{ path, ext });
                if (try isExecutable(io, extended)) return extended;
            }
        }
    }
    return null;
}

fn isExecutable(io: std.Io, path: []const u8) !bool {
    const stat = std.Io.Dir.cwd().statFile(io, path, .{}) catch |err| switch (err) {
        error.FileNotFound, error.NotDir, error.AccessDenied, error.PermissionDenied => return false,
        else => return err,
    };
    if (stat.kind != .file) return false;
    std.Io.Dir.cwd().access(io, path, .{ .execute = true }) catch |err| switch (err) {
        error.FileNotFound, error.AccessDenied, error.PermissionDenied => return false,
        else => return err,
    };
    return true;
}

pub fn sha256File(io: std.Io, path: []const u8) ![32]u8 {
    var file = try std.Io.Dir.cwd().openFile(io, path, .{});
    defer file.close(io);
    var h = std.crypto.hash.sha2.Sha256.init(.{});
    var buffer: [65536]u8 = undefined;
    var offset: u64 = 0;
    while (true) {
        const n = try file.readPositionalAll(io, &buffer, offset);
        if (n == 0) break;
        h.update(buffer[0..n]);
        offset += n;
    }
    return h.finalResult();
}

pub fn sha256Bytes(data: []const u8) [32]u8 {
    var digest: [32]u8 = undefined;
    std.crypto.hash.sha2.Sha256.hash(data, &digest, .{});
    return digest;
}
