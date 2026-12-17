// Verifies host tool diagnostics ignore invalid PATH entries and report x86_64 nasm availability.
const std = @import("std");
const paths = @import("build_test_paths");
const support = @import("support/fixture.zig");

test "doctor: PATH files and tool directories do not hide real executables or abort diagnostics" {
    var f = try support.Fixture.init();
    defer f.deinit();
    try f.copy("build_support");
    try f.write("build.zig",
        \\// Exercises doctor_tool PATH probing in isolation.
        \\const std = @import("std");
        \\pub fn build(b: *std.Build) void {
        \\    const tool = b.addExecutable(.{
        \\        .name = "doctor",
        \\        .root_module = b.createModule(.{
        \\            .root_source_file = b.path("build_support/doctor_tool.zig"),
        \\            .target = b.graph.host,
        \\            .optimize = .debug,
        \\        }),
        \\    });
        \\    const run = b.addRunArtifact(tool);
        \\    run.has_side_effects = true;
        \\    run.addArgs(&.{ "x86_64-linux-gnu", "baseline", "fixture-version", "debug", "fixture-link", "", "", "deps.lock", "x86_64" });
        \\    run.setEnvironmentVariable("PATH", b.option([]const u8, "tool-path", "Tool search path").?);
        \\    run.setEnvironmentVariable("PATHEXT", ".EXE");
        \\    b.step("doctor", "Inspect fixture tools").dependOn(&run.step);
        \\}
    );
    try f.write("not-a-directory", "PATH can contain stale file entries");
    try f.tmp.dir().createDirPath(std.testing.io, "tools/zig");
    try f.tmp.dir().createDirPath(std.testing.io, "tools/zig.EXE");
    const executable = comptime "tools/git" ++ @import("builtin").target.exeFileExt();
    try f.write(executable, "diagnostic presence fixture");
    if (std.Io.File.Permissions.has_executable_bit) {
        var file = try f.tmp.dir().openFile(std.testing.io, executable, .{ .mode = .read_write });
        defer file.close(std.testing.io);
        try file.setPermissions(std.testing.io, .fromMode(0o755));
    }
    const search_path = try f.arena.allocator().print("-Dtool-path={s}{c}{s}", .{
        try f.path("not-a-directory"), std.Io.Dir.path.delimiter, try f.path("tools"),
    });
    const result = try f.success(&.{ paths.zig, "build", "doctor", search_path });
    try support.contains(result.stdout, "tool zig: missing");
    try support.contains(result.stdout, "tool git: present (");
    try support.contains(result.stdout, "tool cmake: missing");
    try support.contains(result.stdout, "tool nasm: missing");
}
