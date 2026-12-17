// Owns isolated temporary test directories that clean up automatically unless explicitly preserved.
const std = @import("std");
const builtin = @import("builtin");

pub const Tmp = struct {
    dir_handle: std.Io.Dir,
    path: [:0]u8,
    keep: bool = false,

    pub fn init() Tmp {
        return initOwned(std.testing.allocator, std.testing.io, std.testing.environ) catch |err|
            std.debug.panic("temporary test directory initialization failed: {t}", .{err});
    }

    pub fn initOwned(allocator: std.mem.Allocator, io: std.Io, environment: std.process.Environ) !Tmp {
        const base = try resolveBaseDir(allocator, environment);
        defer allocator.free(base);

        const root = try std.Io.Dir.path.join(allocator, &.{ base, "wizdns-test" });
        defer allocator.free(root);

        var parent = try std.Io.Dir.cwd().createDirPathOpen(io, root, .{});
        defer parent.close(io);

        var nonce: [12]u8 = undefined;
        while (true) {
            io.random(&nonce);
            const name = std.fmt.bytesToHex(nonce, .lower);
            parent.createDir(io, &name, .default_dir) catch |err| switch (err) {
                error.PathAlreadyExists => continue,
                else => return err,
            };
            errdefer parent.deleteDir(io, &name) catch {};
            const handle = try parent.openDir(io, &name, .{});
            errdefer handle.close(io);
            // Keep paths identical to the OS/Zig build root even through /var or TMPDIR aliases.
            const abs_path = try handle.realPathFileAlloc(io, ".", allocator);
            errdefer allocator.free(abs_path);
            const keep_env = getEnvAlloc(allocator, environment, "WIZDNS_KEEP_TEST_TMP");
            defer if (keep_env) |v| allocator.free(v);
            return .{
                .dir_handle = handle,
                .path = abs_path,
                .keep = if (keep_env) |v| (v.len != 0 and !std.mem.eql(u8, v, "0")) else false,
            };
        }
    }

    pub fn preserve(self: *Tmp) void {
        self.keep = true;
    }

    pub fn deinit(self: *Tmp) void {
        self.dir_handle.close(std.testing.io);
        if (!self.keep) {
            const root = @import("root");
            const deferred = @hasDecl(root, "registerTmpDir") and root.registerTmpDir(self.path);
            if (!deferred) {
                std.Io.Dir.cwd().deleteTree(std.testing.io, self.path) catch {};
            }
        }
        std.testing.allocator.free(self.path);
        self.* = undefined;
    }

    pub fn deinitOwned(self: *Tmp, allocator: std.mem.Allocator, io: std.Io) void {
        self.dir_handle.close(io);
        if (!self.keep) {
            std.Io.Dir.cwd().deleteTree(io, self.path) catch {};
        }
        allocator.free(self.path);
        self.* = undefined;
    }

    pub fn dir(self: *Tmp) std.Io.Dir {
        return self.dir_handle;
    }

    pub fn rootPathAlloc(self: *Tmp, allocator: std.mem.Allocator) ![]u8 {
        return allocator.dupe(u8, self.path);
    }

    pub fn pathAlloc(self: *Tmp, allocator: std.mem.Allocator, rel_path: []const u8) ![]u8 {
        if (rel_path.len == 0) return self.rootPathAlloc(allocator);
        return std.Io.Dir.path.join(allocator, &.{ self.path, rel_path });
    }
};

pub fn writeFile(dir: std.Io.Dir, rel_path: []const u8, data: []const u8) !void {
    if (std.Io.Dir.path.dirname(rel_path)) |parent| {
        try dir.createDirPath(std.testing.io, parent);
    }
    var file = try dir.createFile(std.testing.io, rel_path, .{});
    defer file.close(std.testing.io);
    try file.writeStreamingAll(std.testing.io, data);
}

fn resolveBaseDir(allocator: std.mem.Allocator, environment: std.process.Environ) ![]u8 {
    if (getEnvAlloc(allocator, environment, "WIZDNS_TEST_TMPDIR")) |val| {
        if (val.len != 0) return val;
        allocator.free(val);
    }
    if (builtin.os.tag == .windows) {
        for ([_][]const u8{ "TEMP", "TMP" }) |key| {
            if (getEnvAlloc(allocator, environment, key)) |val| {
                if (val.len != 0) return val;
                allocator.free(val);
            }
        }
        return error.MissingTemporaryDirectory;
    }
    if (getEnvAlloc(allocator, environment, "TMPDIR")) |val| {
        if (val.len != 0) return val;
        allocator.free(val);
    }
    return allocator.dupe(u8, "/tmp");
}

fn getEnvAlloc(allocator: std.mem.Allocator, environment: std.process.Environ, key: []const u8) ?[]u8 {
    return environment.getAlloc(allocator, key) catch null;
}
