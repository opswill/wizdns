// Derives dependency triples, package names and host-execution predicates from a Zig target.
const std = @import("std");

pub fn targetTriple(b: *std.Build, target: std.Target) []const u8 {
    if (target.abi == .none) {
        return b.fmt("{s}-{s}", .{ @tagName(target.cpu.arch), @tagName(target.os.tag) });
    }
    return b.fmt("{s}-{s}-{s}", .{ @tagName(target.cpu.arch), @tagName(target.os.tag), @tagName(target.abi) });
}

pub fn platformDirName(b: *std.Build, target: std.Target) []const u8 {
    return switch (target.os.tag) {
        .linux => b.fmt("linux-{s}-{s}", .{ @tagName(target.cpu.arch), @tagName(target.abi) }),
        .macos => b.fmt("macos-{s}", .{@tagName(target.cpu.arch)}),
        .windows => b.fmt("windows-{s}", .{@tagName(target.cpu.arch)}),
        .freebsd => b.fmt("freebsd-{s}", .{@tagName(target.cpu.arch)}),
        else => targetTriple(b, target),
    };
}

/// Exact OS, CPU architecture and ABI match with the build host (used for SDK/system-library selection).
pub fn isNative(target: std.Target, host: std.Target) bool {
    return target.os.tag == host.os.tag and target.cpu.arch == host.cpu.arch and target.abi == host.abi;
}

/// Whether binaries compiled for `target` can execute directly on `host` without emulation.
pub fn canExecuteOnHost(target: std.Target, host: std.Target) bool {
    if (target.os.tag != host.os.tag or target.cpu.arch != host.cpu.arch) return false;
    return switch (target.os.tag) {
        // Static musl binaries run on any matching-arch Linux host; glibc binaries require a matching ABI.
        .linux => target.abi == host.abi or target.abi.isMusl(),
        // MinGW/GNU and MSVC executables both run natively on matching-arch Windows.
        .windows => true,
        .macos => true,
        else => target.abi == host.abi,
    };
}
