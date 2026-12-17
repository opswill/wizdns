// Verifies reproducible release archives from custom installation prefixes without leftover lock files.
const std = @import("std");
const paths = @import("build_test_paths");
const support = @import("support/fixture.zig");
const host = @import("build_tools").host_io;

test "package: custom prefix archives are deterministic, clean releases/ and survive relocation" {
    var f = try support.Fixture.init();
    defer f.deinit();
    const prefix = try f.path("custom prefix");
    try f.tmp.dir().createDirPath(std.testing.io, "extracted");

    for ([_][]const u8{ "linux-x86_64-musl", "windows-aarch64" }) |target| {
        const a = f.arena.allocator();
        const target_prefix = try a.print("{s}/{s}", .{ prefix, target });
        const binary = if (std.mem.startsWith(u8, target, "windows")) "wizdns.exe" else "wizdns";
        const binary_path = try a.print("{s}/bin/{s}", .{ target_prefix, binary });
        try f.write(binary_path, "package fixture\n");
        try f.write(try a.print("{s}/bin/nested/config.json", .{target_prefix}), "{}\n");
        if (std.Io.File.Permissions.has_executable_bit) {
            var file = try f.tmp.dir().openFile(std.testing.io, binary_path, .{ .mode = .read_write });
            defer file.close(std.testing.io);
            try file.setPermissions(std.testing.io, .fromMode(0o700));
        }
        var args = [_][]const u8{ paths.package, target, try a.print("{s}/bin", .{target_prefix}) };
        _ = try f.success(&args);
        try std.testing.expectError(error.FileNotFound, f.read("releases/SHA256SUMS"));
        const name = try a.print("wizdns-{s}.tar.gz", .{target});
        const archive_path = try a.print("releases/{s}", .{name});
        const checksum_path = try a.print("{s}.sha256", .{archive_path});
        const archive = try f.read(archive_path);
        const checksum = try f.read(checksum_path);
        const digest = try host.sha256File(std.testing.io, try f.path(archive_path));
        try std.testing.expectEqualStrings(try a.print("{s}  {s}\n", .{ std.fmt.bytesToHex(digest, .lower), name }), checksum);
        _ = try f.success(&.{ "tar", "-xzpf", archive_path, "-C", "extracted" });
        try std.testing.expectEqualStrings("package fixture\n", try f.read(try a.print("extracted/{s}/{s}", .{ target, binary })));
        try std.testing.expectEqualStrings("{}\n", try f.read(try a.print("extracted/{s}/nested/config.json", .{target})));
        if (std.Io.File.Permissions.has_executable_bit) {
            const stat = try f.tmp.dir().statFile(std.testing.io, try a.print("extracted/{s}/{s}", .{ target, binary }), .{});
            try std.testing.expectEqual(@as(u32, 0o755), stat.permissions.toMode() & 0o777);
            const config_stat = try f.tmp.dir().statFile(std.testing.io, try a.print("extracted/{s}/nested/config.json", .{target}), .{});
            try std.testing.expectEqual(@as(u32, 0o644), config_stat.permissions.toMode() & 0o777);
        }
        const relocated = try a.print("relocated prefix/{s}", .{target});
        try f.tmp.dir().createDirPath(std.testing.io, "relocated prefix");
        try f.tmp.dir().rename(target_prefix, f.tmp.dir(), relocated, std.testing.io);
        args[2] = try f.path(try a.print("{s}/bin", .{relocated}));
        _ = try f.success(&args);
        try std.testing.expectEqualSlices(u8, archive, try f.read(archive_path));
        try std.testing.expectEqualStrings(checksum, try f.read(checksum_path));
    }

    // Missing source fails before replacement and preserves the valid pair.
    const archive = try f.read("releases/wizdns-linux-x86_64-musl.tar.gz");
    const sums = try f.read("releases/wizdns-linux-x86_64-musl.tar.gz.sha256");
    try support.failed(try f.run(&.{ paths.package, "linux-x86_64-musl", "missing source" }));
    try std.testing.expectEqualSlices(u8, archive, try f.read("releases/wizdns-linux-x86_64-musl.tar.gz"));
    try std.testing.expectEqualStrings(sums, try f.read("releases/wizdns-linux-x86_64-musl.tar.gz.sha256"));

    // Invalid checksum destination must not replace the existing archive or delete unrelated data.
    const checksum_path = "releases/wizdns-linux-x86_64-musl.tar.gz.sha256";
    try f.tmp.dir().deleteFile(std.testing.io, checksum_path);
    try f.write(checksum_path ++ "/sentinel", "keep\n");
    try f.write("replacement/wizdns", "new generation\n");
    try support.failed(try f.run(&.{ paths.package, "linux-x86_64-musl", "replacement" }));
    try std.testing.expectEqualSlices(u8, archive, try f.read("releases/wizdns-linux-x86_64-musl.tar.gz"));
    try std.testing.expectEqualStrings("keep\n", try f.read(checksum_path ++ "/sentinel"));
    try f.tmp.dir().deleteTree(std.testing.io, checksum_path);
    _ = try f.success(&.{ paths.package, "linux-x86_64-musl", "replacement" });
    const digest = try host.sha256File(std.testing.io, try f.path("releases/wizdns-linux-x86_64-musl.tar.gz"));
    try std.testing.expectEqualStrings(try f.arena.allocator().print("{s}  wizdns-linux-x86_64-musl.tar.gz\n", .{std.fmt.bytesToHex(digest, .lower)}), try f.read(checksum_path));
    try std.testing.expect(!std.mem.eql(u8, archive, try f.read("releases/wizdns-linux-x86_64-musl.tar.gz")));

    // releases/ must not retain temporary staging directories or hidden lock files.
    var releases = try f.tmp.dir().openDir(std.testing.io, "releases", .{ .iterate = true });
    defer releases.close(std.testing.io);
    var iter = releases.iterate();
    while (try iter.next(std.testing.io)) |entry| {
        try std.testing.expect(!std.mem.startsWith(u8, entry.name, "."));
    }
}

test "package: target names cannot escape the release directory or inject checksum lines" {
    var f = try support.Fixture.init();
    defer f.deinit();
    try f.write("source/wizdns", "fixture\n");
    for ([_][]const u8{ "", ".", "..", "../outside", "nested/target", "nested\\target", "target:stream", "target\nline", "target\rline" }) |target| {
        const result = try f.run(&.{ paths.package, target, "source" });
        try support.failed(result);
        try support.contains(result.stderr, "InvalidTargetName");
    }
    try std.testing.expectError(error.FileNotFound, f.tmp.dir().statFile(std.testing.io, "releases", .{}));
}
