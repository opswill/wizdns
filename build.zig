// Defines WizDNS build, test, dependency, packaging and diagnostic entry points.
const std = @import("std");
const builtin = @import("builtin");

comptime {
    if (builtin.zig_version.order(.{ .major = 0, .minor = 17, .patch = 1 }) == .lt)
        @compileError("wizdns requires Zig 0.17.1 or newer");
}

const build_steps = @import("build_support/build_steps.zig");
const compilation = @import("build_support/compilation.zig");
const deps = @import("build_support/deps.zig");
const doctor = @import("build_support/doctor.zig");
const options = @import("build_support/options.zig");
const package = @import("build_support/package.zig");
const sdk = @import("build_support/sdk.zig");
const targets = @import("build_support/targets.zig");
const tests = @import("build_support/tests.zig");
const HostTools = @import("build_support/tools.zig").HostTools;

pub fn build(b: *std.Build) void {
    const opts = options.parse(b);

    // Keep top-level help focused on WizDNS entry points.
    _ = b.top_level_steps.swapRemove("install");
    _ = b.top_level_steps.swapRemove("uninstall");

    const host_tools = HostTools.init(b);
    const selected_sysroot = sdk.configure(b, host_tools, opts.target.result, opts.sysroot, opts.sdk);
    const deps_verify = deps.register(b, host_tools, opts.target.result, selected_sysroot, opts.deps_lock_path);
    const selected_deps_verify = if (opts.build_config.use_local_deps) deps_verify else null;

    var compiler = compilation.Compiler.init(
        b,
        opts.target,
        opts.optimize,
        opts.build_config,
        selected_sysroot,
        selected_deps_verify,
    );

    const selected_exe = compiler.createExecutable();
    const selected_install_exe = b.addInstallArtifact(selected_exe, .{});
    const selected_install_config = b.addInstallFileWithDir(b.path("config.json"), .bin, "config.json");

    const build_step = b.step("build", "Build and install selected target (-Dtarget; default: native, debug) into <prefix>/bin");
    build_step.dependOn(&selected_install_exe.step);
    build_step.dependOn(&selected_install_config.step);
    b.default_step = build_step;

    const selected_output_dir = targets.platformDirName(b, opts.target.result);
    const selected_bin_path = b.graph.path(.install_bin, selected_exe.out_filename);

    package.register(b, host_tools, selected_output_dir, build_step);
    tests.register(b, &compiler, host_tools, build_step, selected_bin_path, opts.test_timeout, opts.test_filters);

    const format_step = b.step("format", "Format Zig source, tests and build tools (-Dfmt-check=true to check only)");
    const format_cmd = b.addFmt(.{
        .paths = b.pathList(&.{ "src", "tests", "build.zig", "build.zig.zon", "build_support" }),
        .check = opts.fmt_check,
    });
    format_step.dependOn(&format_cmd.step);

    doctor.register(b, host_tools, opts.target.result, selected_sysroot.path, opts.build_config, opts.optimize, opts.deps_lock_path);
    build_steps.registerCleanup(b, opts.sdk.sdk_dir orelse "deps/sdk");
}
