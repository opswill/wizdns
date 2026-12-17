// Exercises production SDK graph setup without compiling a macOS product.
const std = @import("std");
const sdk = @import("build_support/sdk.zig");
const targets = @import("build_support/targets.zig");
const HostTools = @import("build_support/tools.zig").HostTools;

pub fn build(b: *std.Build) void {
    const target = b.standardTargetOptions(.{});
    const pretend_native = b.option(bool, "pretend-native", "Check native macOS SDK selection") orelse false;
    const explicit = b.option([]const u8, "sysroot", "Explicit SDK path");
    const requested_sdk = b.option([]const u8, "sdk-dir", "Final managed SDK root");
    const host = b.graph.host;
    const tools = HostTools.init(b);
    if (pretend_native) b.graph.host = target;
    const setup = sdk.configure(b, tools, target.result, explicit, .{
        .manifest_url = b.option([]const u8, "sdk-manifest-url", "Local manifest URL") orelse "file:///missing-manifest",
        .sdk_dir = requested_sdk,
    });
    b.graph.host = host;

    const ready = b.step("sdk-ready", "Ensure SDK availability");
    if (explicit != null or pretend_native or target.result.os.tag != .macos or targets.isNative(target.result, host.result)) {
        std.debug.assert(setup.ready == null);
        if (explicit) |path| {
            std.debug.assert(setup.path != null);
            std.debug.assert(std.mem.endsWith(u8, setup.path.?, path));
        } else std.debug.assert(setup.path == null);
    } else {
        std.debug.assert(setup.ready != null and setup.path != null);
        const expected = requested_sdk orelse b.fmt("deps/sdk/{s}/MacOSX.sdk", .{targets.targetTriple(b, target.result)});
        std.debug.assert(std.mem.endsWith(u8, setup.path.?, expected));
        ready.dependOn(setup.ready.?);
    }

    var changed = host.result;
    std.debug.assert(targets.isNative(changed, host.result));
    changed.cpu.arch = if (changed.cpu.arch == .aarch64) .x86_64 else .aarch64;
    std.debug.assert(!targets.isNative(changed, host.result));
    changed = host.result;
    changed.os.tag = if (changed.os.tag == .macos) .linux else .macos;
    std.debug.assert(!targets.isNative(changed, host.result));
    changed = host.result;
    changed.abi = if (changed.abi == .gnu) .musl else .gnu;
    std.debug.assert(!targets.isNative(changed, host.result));
}
