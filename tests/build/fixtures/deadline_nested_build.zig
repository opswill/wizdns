// Builds finite nested runners with independent deadlines and installs the outer executable.
const std = @import("std");

fn module(b: *std.Build, source: []const u8, timeout: u32) *std.Build.Module {
    const m = b.createModule(.{ .root_source_file = b.path(source), .target = b.graph.host, .optimize = .debug });
    const limits = b.addOptions();
    limits.addOption([]const u8, "suite_name", "nested-fixture");
    limits.addOption(u32, "timeout_seconds", timeout);
    limits.addOption(bool, "init_winsock", false);
    m.addOptions("test_limits", limits);
    m.addAnonymousImport("process_scope", .{ .root_source_file = b.path("tests/support/platform/process_scope.zig"), .link_libc = true });
    return m;
}

pub fn build(b: *std.Build) void {
    const peer = b.addExecutable(.{
        .name = "peer",
        .root_module = b.createModule(.{ .root_source_file = b.path("peer.zig"), .target = b.graph.host, .optimize = .debug }),
    });
    const inner_module = module(b, "inner.zig", 15);
    const inner_options = b.addOptions();
    inner_options.addOptionPath("peer", peer.getEmittedBin());
    inner_module.addOptions("options", inner_options);

    const runner: std.Build.Step.Compile.TestRunner = .{ .path = b.path("tests/support/core/runner.zig"), .mode = .simple };
    const inner = b.addTest(.{ .root_module = inner_module, .test_runner = runner });

    const outer_module = module(b, "outer.zig", if (b.option(bool, "deadline", "Expire the outer scope") orelse false) 2 else 15);
    const outer_options = b.addOptions();
    outer_options.addOptionPath("inner", inner.getEmittedBin());
    outer_module.addOptions("options", outer_options);
    const outer = b.addTest(.{ .root_module = outer_module, .test_runner = runner });
    b.getInstallStep().dependOn(&b.addInstallFile(outer.getEmittedBin(), b.fmt("outer{s}", .{b.graph.host.result.exeFileExt()})).step);
}
