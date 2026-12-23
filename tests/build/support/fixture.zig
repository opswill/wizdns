// Isolates build-tool subprocesses and filesystem fixtures from the working checkout.
const std = @import("std");
const paths = @import("build_test_paths");
const tmpdir = @import("../../support/core/tmpdir.zig");

pub const Fixture = struct {
    arena: *std.heap.ArenaAllocator,
    tmp: tmpdir.Tmp,
    root: []const u8,
    env: std.process.Environ.Map,

    pub fn init() !Fixture {
        const arena = try std.testing.allocator.create(std.heap.ArenaAllocator);
        errdefer std.testing.allocator.destroy(arena);
        arena.* = std.heap.ArenaAllocator.init(std.testing.allocator);
        errdefer arena.deinit();
        const a = arena.allocator();

        var tmp = try tmpdir.Tmp.initOwned(a, std.testing.io, std.testing.environ);
        errdefer tmp.deinitOwned(a, std.testing.io);
        const root = tmp.path;

        var env = try std.testing.environ.createMap(a);
        try env.put("ZIG", paths.zig);
        try env.put("NO_COLOR", "1");
        try normalizeCachePaths(a, &env, try std.Io.Dir.cwd().realPathFileAlloc(std.testing.io, ".", a));
        return .{ .arena = arena, .tmp = tmp, .root = root, .env = env };
    }

    pub fn deinit(self: *Fixture) void {
        if (!self.tmp.keep) {
            const root = @import("root");
            if (@hasDecl(root, "registerTmpDir") and root.registerTmpDir(self.tmp.path)) {
                self.tmp.keep = true;
            }
        }
        self.tmp.deinitOwned(self.arena.allocator(), std.testing.io);
        self.arena.deinit();
        std.testing.allocator.destroy(self.arena);
    }

    pub fn path(self: *Fixture, relative: []const u8) ![]u8 {
        return self.arena.allocator().print("{s}/{s}", .{ self.root, relative });
    }

    pub fn fileUrl(self: *Fixture, relative: []const u8) ![]const u8 {
        const a = self.arena.allocator();
        const normalized = try self.path(relative);
        for (normalized) |*byte| if (byte.* == std.Io.Dir.path.sep) {
            byte.* = '/';
        };
        const uri: std.Uri = .{
            .scheme = "file",
            .host = .{ .raw = "" },
            .path = .{ .raw = if (std.mem.startsWith(u8, normalized, "/")) normalized else try a.print("/{s}", .{normalized}) },
        };
        return std.fmt.allocPrint(a, "{f}", .{uri});
    }

    pub fn write(self: *Fixture, path_: []const u8, contents: []const u8) !void {
        if (std.Io.Dir.path.dirname(path_)) |parent| try self.tmp.dir().createDirPath(std.testing.io, parent);
        try self.tmp.dir().writeFile(std.testing.io, .{ .sub_path = path_, .data = contents });
    }

    pub fn read(self: *Fixture, path_: []const u8) ![]const u8 {
        return self.tmp.dir().readFileAlloc(std.testing.io, path_, self.arena.allocator(), .limited(64 * 1024 * 1024));
    }

    pub fn run(self: *Fixture, argv: []const []const u8) !std.process.RunResult {
        return self.runIn(self.root, argv);
    }

    pub fn runIn(self: *Fixture, cwd: []const u8, argv: []const []const u8) !std.process.RunResult {
        const allocator = self.arena.allocator();
        const resolved = try allocator.dupe([]const u8, argv);
        if (!std.Io.Dir.path.isAbsolute(argv[0]) and std.Io.Dir.path.dirname(argv[0]) != null) {
            resolved[0] = try std.Io.Dir.cwd().realPathFileAlloc(std.testing.io, argv[0], allocator);
        }
        return @import("build_tools").host_io.runCollect(allocator, std.testing.io, .{
            .argv = resolved,
            .cwd = .{ .path = cwd },
            .env = &self.env,
        });
    }

    pub fn success(self: *Fixture, argv: []const []const u8) !std.process.RunResult {
        const result = try self.run(argv);
        if (result.term != .exited or result.term.exited != 0) {
            self.tmp.preserve();
            std.debug.print("fixture command failed ({any}): {s}\npreserved fixture: {s}\nstdout:\n{s}\nstderr:\n{s}\n", .{
                result.term, argv[0], self.root, result.stdout, result.stderr,
            });
            return error.CommandFailed;
        }
        return result;
    }

    pub fn copy(self: *Fixture, relative: []const u8) !void {
        const host = @import("build_tools").host_io;
        const ctx: host.Context = .{ .allocator = self.arena.allocator(), .io = std.testing.io, .env = &self.env };
        const source = try self.arena.allocator().print("{s}/{s}", .{ paths.root, relative });
        const stat = try std.Io.Dir.cwd().statFile(std.testing.io, source, .{});
        if (stat.kind == .directory) return ctx.copyTree(source, try self.path(relative));
        if (std.Io.Dir.path.dirname(relative)) |parent| try self.tmp.dir().createDirPath(std.testing.io, parent);
        try std.Io.Dir.cwd().copyFile(source, self.tmp.dir(), relative, std.testing.io, .{});
    }
};

pub fn normalizeCachePaths(allocator: std.mem.Allocator, env: *std.process.Environ.Map, caller_root: []const u8) !void {
    for ([_][]const u8{ "ZIG_GLOBAL_CACHE_DIR", "ZIG_LOCAL_CACHE_DIR" }) |key| {
        if (env.get(key)) |value| {
            if (!std.Io.Dir.path.isAbsolute(value)) {
                const resolved = try std.Io.Dir.path.resolveAlloc(allocator, &.{ caller_root, value });
                defer allocator.free(resolved);
                try env.put(key, resolved);
            }
        }
    }
}

pub fn contains(text: []const u8, needle: []const u8) !void {
    if (std.mem.indexOf(u8, text, needle) == null) {
        std.debug.print("Missing '{s}' in:\n{s}\n", .{ needle, text });
        return error.TestExpectedEqual;
    }
}

pub fn failed(result: std.process.RunResult) !void {
    try std.testing.expect(result.term != .exited or result.term.exited != 0);
}
