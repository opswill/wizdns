// Registers dependency lock resolution, source synchronization, builds and verification.
const std = @import("std");
const targets = @import("targets.zig");
const sdk = @import("sdk.zig");
const HostTools = @import("tools.zig").HostTools;

pub fn register(
    b: *std.Build,
    tools: HostTools,
    selected_target: std.Target,
    sysroot: sdk.Setup,
    deps_lock_path: []const u8,
) *std.Build.Step {
    const resolve_step = b.step("deps-resolve", "Resolve latest stable upstream commits and atomically update deps.lock (or -Ddeps-lock)");
    const resolver = b.addRunArtifact(tools.deps);
    resolver.setCwd(b.path("."));
    resolver.addArgs(&.{ "resolve", deps_lock_path });
    resolver.has_side_effects = true;
    resolve_step.dependOn(&resolver.step);

    const fetch_step = b.step("deps-fetch", "Synchronize deps/src to exact commits in deps.lock (-Ddeps-lock); prepares cross-target SDK");
    const fetch = b.addRunArtifact(tools.deps);
    fetch.setCwd(b.path("."));
    fetch.addArgs(&.{ "fetch", deps_lock_path });
    fetch.has_side_effects = true;

    const triple = targets.targetTriple(b, selected_target);
    const name = targets.platformDirName(b, selected_target);
    const common = &.{ deps_lock_path, name, triple, sysroot.path orelse "none" };

    const verify = dependencyRun(b, tools.deps, "verify", common);
    verify.setName(b.fmt("verify-deps-{s}", .{name}));

    const fingerprint = dependencyRun(b, tools.deps, "fingerprint", common);
    const build = dependencyRun(b, tools.deps, "build", common);
    build.addFileArg(tools.zig_tool.getEmittedBin());
    build.addFileArg(.zig_exe);

    if (sysroot.ready) |ready| {
        for ([_]*std.Build.Step{ &fetch.step, &verify.step, &fingerprint.step, &build.step }) |step| {
            step.dependOn(ready);
        }
    }

    fetch_step.dependOn(&fetch.step);
    b.step("deps", "Build selected-target static libraries from deps/src into deps/install/<triple>").dependOn(&build.step);
    b.step("deps-fingerprint", "Print selected-target SHA-256 dependency fingerprint (does not build libraries)").dependOn(&fingerprint.step);
    b.step("deps-verify", "Verify selected-target libraries and fingerprint (does not build libraries)").dependOn(&verify.step);
    return &verify.step;
}

fn dependencyRun(b: *std.Build, tool: *std.Build.Step.Compile, command: []const u8, common: []const []const u8) *std.Build.Step.Run {
    const run = b.addRunArtifact(tool);
    run.setCwd(b.path("."));
    run.addArg(command);
    run.addArgs(common);
    run.has_side_effects = true;
    return run;
}
