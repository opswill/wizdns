// Verifies remote cache identity, commit ordering, and failure cleanup.

const std = @import("std");
const remote_cache = @import("wizdns").internals.resources.source.remote_cache;
const tmpdir = @import("../../support/core/tmpdir.zig");
const compat_fs = @import("wizdns").platform.compat.fs;
const resources = @import("wizdns").resources;
const ResponseServer = @import("http_response_server.zig").ResponseServer;

test "resources.remote_cache: successful publication and disk commit prune only unreferenced cache identities after registration" {
    const allocator = std.testing.allocator;
    for ([_]enum { success, parse_failure, write_failure }{ .success, .parse_failure, .write_failure }) |scenario| {
        var tmp = tmpdir.Tmp.init();
        defer tmp.deinit();
        const root = try tmp.rootPathAlloc(allocator);
        defer allocator.free(root);
        const body = if (scenario == .parse_failure) "{invalid domain list}" else "fresh.example\n";
        const response = try allocator.print("HTTP/1.1 200 OK\r\nContent-Length: {d}\r\nConnection: close\r\n\r\n{s}", .{ body.len, body });
        defer allocator.free(response);
        var server = try ResponseServer.init(allocator, &.{response}, &.{0}, null);
        defer server.deinit() catch |err| std.debug.panic("resource HTTP fixture failed: {t}", .{err});
        const url = try allocator.print("http://127.0.0.1:{d}/list", .{server.port});
        defer allocator.free(url);
        const old_url = "https://example.com/old";
        try remote_cache.save(std.testing.io, allocator, root, "list/a", old_url, "old.example\n", "old-etag", null);
        try remote_cache.save(std.testing.io, allocator, root, "list_a", old_url, "other.example\n", "other-etag", null);
        try tmpdir.writeFile(tmp.dir(), "notes.cache", "unrelated");
        try tmpdir.writeFile(tmp.dir(), "list-not_a_hash.meta", "unrelated");
        try tmpdir.writeFile(tmp.dir(), "ordinary file-dead.cache", "unrelated");

        WriteFailure.fail_at = 1;
        WriteFailure.writes = 0;
        WriteFailure.failed = false;
        WriteFailure.closed = false;
        WriteFailure.removed = false;
        var vtable = std.testing.io.vtable.*;
        vtable.fileWritePositional = WriteFailure.write;
        const io = if (scenario == .write_failure)
            std.Io{ .userdata = std.testing.io.userdata, .vtable = &vtable }
        else
            std.testing.io;
        var mgr = try resources.ResourceManager.init(io, allocator, null);
        defer mgr.deinit();
        const added = mgr.addResource(.{
            .name = "list/a",
            .type = .remote,
            .format = .domain_list,
            .source = .{ .remote = .{ .url = url, .cache_path = root, .retry = 0 } },
        });
        if (scenario == .parse_failure) {
            if (added) |_| return error.TestExpectedParseFailure else |_| {}
        } else {
            try added;
            try std.testing.expect(try mgr.isDomainInResource("list/a", "fresh.example"));
        }
        const before = try remote_cache.loadFromCache(std.testing.io, allocator, root, "list/a", old_url);
        allocator.free(before);
        try mgr.addResource(.{
            .name = "list_a",
            .type = .remote,
            .format = .domain_list,
            .source = .{ .remote = .{ .url = old_url, .cache_path = root } },
        });
        mgr.freeze();
        if (scenario == .success) {
            try std.testing.expectError(error.FileNotFound, remote_cache.loadFromCache(std.testing.io, allocator, root, "list/a", old_url));
            try std.testing.expectError(error.FileNotFound, remote_cache.loadCacheMeta(std.testing.io, allocator, root, "list/a", old_url));
            const fresh = try remote_cache.loadFromCache(std.testing.io, allocator, root, "list/a", url);
            defer allocator.free(fresh);
            try std.testing.expectEqualStrings(body, fresh);
        } else {
            const old = try remote_cache.loadFromCache(std.testing.io, allocator, root, "list/a", old_url);
            defer allocator.free(old);
            try std.testing.expectEqualStrings("old.example\n", old);
            const meta = try remote_cache.loadCacheMeta(std.testing.io, allocator, root, "list/a", old_url);
            defer meta.deinit(allocator);
            try std.testing.expectEqualStrings("old-etag", meta.etag.?);
        }
        try std.testing.expect(try mgr.isDomainInResource("list_a", "other.example"));
        const other = try remote_cache.loadFromCache(std.testing.io, allocator, root, "list_a", old_url);
        defer allocator.free(other);
        try std.testing.expectEqualStrings("other.example\n", other);
        const other_meta = try remote_cache.loadCacheMeta(std.testing.io, allocator, root, "list_a", old_url);
        defer other_meta.deinit(allocator);
        try std.testing.expectEqualStrings("other-etag", other_meta.etag.?);
        for ([_][]const u8{ "notes.cache", "list-not_a_hash.meta", "ordinary file-dead.cache" }) |name| {
            const notes_path = try tmp.pathAlloc(allocator, name);
            defer allocator.free(notes_path);
            const notes = try compat_fs.readFileAlloc(std.testing.io, allocator, notes_path, 100);
            defer allocator.free(notes);
            try std.testing.expectEqualStrings("unrelated", notes);
        }
    }
}

test "resources.remote_cache: missing current disk body prevents pruning" {
    const allocator = std.testing.allocator;
    var tmp = tmpdir.Tmp.init();
    defer tmp.deinit();
    const root = try tmp.rootPathAlloc(allocator);
    defer allocator.free(root);
    const old_url = "https://example.com/old";
    try remote_cache.save(std.testing.io, allocator, root, "rules", old_url, "old", "old-etag", null);
    const current: remote_cache.CacheIdentity = .{ .name = "rules", .url = "https://example.com/new" };
    try std.testing.expectError(error.FileNotFound, remote_cache.pruneUnused(std.testing.io, allocator, root, current, &.{current}));
    const old = try remote_cache.loadFromCache(std.testing.io, allocator, root, "rules", old_url);
    defer allocator.free(old);
    try std.testing.expectEqualStrings("old", old);
}

test "resources.remote_cache: sanitized and truncated names retain separate content and validators" {
    const allocator = std.testing.allocator;
    var tmp = tmpdir.Tmp.init();
    defer tmp.deinit();
    const root = try tmp.rootPathAlloc(allocator);
    defer allocator.free(root);
    const url = "https://example.com/list";
    const names = [_][]const u8{ "list/a", "list_a", &@as([64]u8, @splat('a')) ++ "first", &@as([64]u8, @splat('a')) ++ "second" };
    for (names) |name| {
        try remote_cache.save(std.testing.io, allocator, root, name, url, name, name, null);
    }
    for (names) |name| {
        const content = try remote_cache.loadFromCache(std.testing.io, allocator, root, name, url);
        defer allocator.free(content);
        try std.testing.expectEqualStrings(name, content);
        const meta = try remote_cache.loadCacheMeta(std.testing.io, allocator, root, name, url);
        defer meta.deinit(allocator);
        try std.testing.expectEqualStrings(name, meta.etag.?);
    }
}

const WriteFailure = struct {
    var fail_at: usize = 0;
    var writes: usize = 0;
    var failed: bool = false;
    var closed: bool = false;
    var removed: bool = false;

    fn write(userdata: ?*anyopaque, file: std.Io.File, header: []const u8, data: []const []const u8, splat: usize, offset: u64) std.Io.File.WritePositionalError!usize {
        writes += 1;
        if (writes == fail_at) {
            failed = true;
            return error.NoSpaceLeft;
        }
        return std.testing.io.vtable.fileWritePositional(userdata, file, header, data, splat, offset);
    }

    fn close(userdata: ?*anyopaque, files: []const std.Io.File) void {
        std.testing.io.vtable.fileClose(userdata, files);
        if (failed) closed = true;
    }

    fn delete(userdata: ?*anyopaque, dir: std.Io.Dir, path: []const u8) std.Io.Dir.DeleteFileError!void {
        if (failed and std.mem.endsWith(u8, path, ".tmp")) {
            if (!closed) return error.AccessDenied;
            removed = true;
        }
        return std.testing.io.vtable.dirDeleteFile(userdata, dir, path);
    }
};

test "resources.remote_cache: failed content and metadata writes close before removing temporary files" {
    const allocator = std.testing.allocator;
    for ([_]usize{ 1, 2 }) |fail_at| {
        var tmp = tmpdir.Tmp.init();
        defer tmp.deinit();
        const root = try tmp.rootPathAlloc(allocator);
        defer allocator.free(root);
        WriteFailure.fail_at = fail_at;
        WriteFailure.writes = 0;
        WriteFailure.failed = false;
        WriteFailure.closed = false;
        WriteFailure.removed = false;
        var vtable = std.testing.io.vtable.*;
        vtable.fileWritePositional = WriteFailure.write;
        vtable.fileClose = WriteFailure.close;
        vtable.dirDeleteFile = WriteFailure.delete;
        const io = std.Io{ .userdata = std.testing.io.userdata, .vtable = &vtable };
        try std.testing.expectError(error.WriteFailed, remote_cache.save(io, allocator, root, "rules", "https://example.com/list", "content", "etag", null));
        try std.testing.expect(WriteFailure.failed and WriteFailure.closed and WriteFailure.removed);
        const files = try compat_fs.listFilePathsMatchingAlloc(std.testing.io, allocator, root, "", ".tmp");
        defer {
            for (files) |file| allocator.free(file);
            allocator.free(files);
        }
        try std.testing.expectEqual(@as(usize, 0), files.len);
        try std.testing.expectError(error.FileNotFound, remote_cache.loadCacheMeta(std.testing.io, allocator, root, "rules", "https://example.com/list"));
    }
}

fn denyMetadataDeletion(userdata: ?*anyopaque, dir: std.Io.Dir, path: []const u8) std.Io.Dir.DeleteFileError!void {
    if (std.mem.endsWith(u8, path, ".meta")) return error.AccessDenied;
    return std.testing.io.vtable.dirDeleteFile(userdata, dir, path);
}

test "resources.remote_cache: failed validator invalidation preserves old content" {
    const allocator = std.testing.allocator;
    var tmp = tmpdir.Tmp.init();
    defer tmp.deinit();
    const root = try tmp.rootPathAlloc(allocator);
    defer allocator.free(root);
    const url = "https://example.com/list";
    try remote_cache.save(std.testing.io, allocator, root, "rules", url, "old", "old-etag", "old-date");

    var vtable = std.testing.io.vtable.*;
    vtable.dirDeleteFile = denyMetadataDeletion;
    const io = std.Io{ .userdata = std.testing.io.userdata, .vtable = &vtable };
    try std.testing.expectError(error.AccessDenied, remote_cache.save(io, allocator, root, "rules", url, "new", "new-etag", null));

    const old = try remote_cache.loadFromCache(std.testing.io, allocator, root, "rules", url);
    defer allocator.free(old);
    try std.testing.expectEqualStrings("old", old);
    const old_meta = try remote_cache.loadCacheMeta(std.testing.io, allocator, root, "rules", url);
    defer old_meta.deinit(allocator);
    try std.testing.expectEqualStrings("old-etag", old_meta.etag.?);
    try std.testing.expectEqualStrings("old-date", old_meta.last_modified.?);

    try remote_cache.save(std.testing.io, allocator, root, "rules", url, "new", "new-etag", null);
    const new = try remote_cache.loadFromCache(std.testing.io, allocator, root, "rules", url);
    defer allocator.free(new);
    try std.testing.expectEqualStrings("new", new);
    const new_meta = try remote_cache.loadCacheMeta(std.testing.io, allocator, root, "rules", url);
    defer new_meta.deinit(allocator);
    try std.testing.expectEqualStrings("new-etag", new_meta.etag.?);
    try std.testing.expect(new_meta.last_modified == null);
}
