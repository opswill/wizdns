// Registers build environment and dependency diagnostics.
const std = @import("std");
const compilation = @import("compilation.zig");
const deps_manifest = @import("deps_manifest.zig");
const targets = @import("targets.zig");
const HostTools = @import("tools.zig").HostTools;

pub fn register(
    b: *std.Build,
    tools: HostTools,
    target: std.Target,
    sysroot: ?[]const u8,
    config: compilation.BuildConfig,
    optimize: std.lang.Optimize,
    deps_lock_path: []const u8,
) void {
    const doctor = b.addRunArtifact(tools.doctor);
    doctor.has_side_effects = true;
    doctor.setCwd(b.path("."));
    doctor.addArgs(&.{
        targets.targetTriple(b, target),
        target.cpu.model.name,
        config.version,
        @tagName(optimize),
        compilation.linkModeName(config, target),
        if (config.use_local_deps) config.local_deps_path else "",
        sysroot orelse "",
        deps_lock_path,
        @tagName(target.cpu.arch),
    });
    for (deps_manifest.dependency_specs) |spec| doctor.addArg(spec.name);
    b.step("doctor", "Print selected target, linkage, tool availability and dependency metadata (does not build dependencies)").dependOn(&doctor.step);
}
