// Compiles each host build helper once per build graph so steps and regressions share artifacts.
const std = @import("std");

pub const HostTools = struct {
    deps: *std.Build.Step.Compile,
    zig_tool: *std.Build.Step.Compile,
    sdk: *std.Build.Step.Compile,
    doctor: *std.Build.Step.Compile,
    package: *std.Build.Step.Compile,

    pub fn init(b: *std.Build) HostTools {
        return .{
            .deps = hostExe(b, "wizdns-deps", "build_support/deps_tool.zig", .debug),
            .zig_tool = hostExe(b, "zig-tool", "build_support/zig_tool.zig", .debug),
            .sdk = hostExe(b, "wizdns-sdk", "build_support/sdk_tool.zig", .debug),
            .doctor = hostExe(b, "wizdns-doctor", "build_support/doctor_tool.zig", .debug),
            .package = hostExe(b, "wizdns-package", "build_support/package.zig", .safe),
        };
    }

    fn hostExe(b: *std.Build, name: []const u8, source: []const u8, optimize: std.lang.Optimize) *std.Build.Step.Compile {
        return b.addExecutable(.{
            .name = name,
            .root_module = b.createModule(.{
                .root_source_file = b.path(source),
                .target = b.graph.host,
                .optimize = optimize,
            }),
        });
    }
};
