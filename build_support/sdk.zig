// Selects native system SDKs or automatically prepares the selected cross-target macOS SDK.
const std = @import("std");
const build_steps = @import("build_steps.zig");
const targets = @import("targets.zig");
const HostTools = @import("tools.zig").HostTools;

pub const Options = struct {
    manifest_url: []const u8,
    sdk_dir: ?[]const u8 = null,
};

pub const Setup = struct {
    path: ?[]const u8 = null,
    ready: ?*std.Build.Step = null,
};

pub fn configure(b: *std.Build, tools: HostTools, target: std.Target, explicit: ?[]const u8, opts: Options) Setup {
    if (explicit) |path| return .{ .path = path };
    if (target.os.tag != .macos or targets.isNative(target, b.graph.host.result)) return .{};
    const triple = targets.targetTriple(b, target);
    const path = build_steps.rootPath(b, opts.sdk_dir orelse b.fmt("deps/sdk/{s}/MacOSX.sdk", .{triple}));
    if (target.cpu.arch != .x86_64 and target.cpu.arch != .aarch64) {
        return .{ .path = path, .ready = &b.addFail("Automatic macOS SDK preparation supports x86_64 and aarch64; use -Dsysroot for another SDK").step };
    }
    const run = b.addRunArtifact(tools.sdk);
    run.has_side_effects = true;
    run.setCwd(b.path("."));
    run.setName(b.fmt("ensure-sdk-{s}", .{triple}));
    run.addArgs(&.{
        "--ensure",
        "--arch",
        if (target.cpu.arch == .x86_64) "x86_64" else "arm64",
        "--triple",
        triple,
        "--sdk-dir",
        path,
        "--cache-dir",
    });
    run.addDirectoryArg(b.graph.path(.local_cache, b.fmt("wizdns-sdk/{s}", .{triple})));
    run.addArgs(&.{
        "--manifest-url",
        opts.manifest_url,
    });
    return .{ .path = path, .ready = &run.step };
}
