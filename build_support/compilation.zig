// Configures executable and test compilation, cached C bindings and target linkage.
const std = @import("std");
const sdk = @import("sdk.zig");
const targets = @import("targets.zig");

pub const BuildConfig = struct {
    version: []const u8,
    use_local_deps: bool,
    local_deps_path: []const u8,
    strip: bool,
    lto: ?bool,
};

fn isFullyStatic(target: std.Target) bool {
    return target.os.tag == .linux and target.abi.isMusl();
}

pub fn linkModeName(config: BuildConfig, target: std.Target) []const u8 {
    if (isFullyStatic(target)) return "fully static (including libc)";
    if (config.use_local_deps) return "static dependencies (target default libc)";
    return "library search (linkage selected by linker)";
}

const TranslatedBinding = enum {
    pcre2,
    nghttp3,
    ngtcp2,
};

const TranslatedBindingModules = struct {
    pcre2: *std.Build.Module,
    nghttp3: *std.Build.Module,
    ngtcp2: *std.Build.Module,
};

/// Caches shared TranslateC modules, Windows event bindings and the test public facade across artifacts.
pub const Compiler = struct {
    b: *std.Build,
    target: std.Build.ResolvedTarget,
    selected_optimize: std.lang.Optimize,
    config: BuildConfig,
    sysroot: sdk.Setup,
    deps_verify: ?*std.Build.Step,
    build_options: *std.Build.Step.Options,

    test_public_root: ?std.Build.LazyPath = null,
    bindings_debug: ?TranslatedBindingModules = null,
    bindings_selected: ?TranslatedBindingModules = null,
    windows_events_debug: ?*std.Build.Module = null,
    windows_events_selected: ?*std.Build.Module = null,

    pub fn init(
        b: *std.Build,
        target: std.Build.ResolvedTarget,
        optimize: std.lang.Optimize,
        config: BuildConfig,
        sysroot: sdk.Setup,
        deps_verify: ?*std.Build.Step,
    ) Compiler {
        const build_options = b.addOptions();
        build_options.addOption([]const u8, "version", config.version);
        return .{
            .b = b,
            .target = target,
            .selected_optimize = optimize,
            .config = config,
            .sysroot = sysroot,
            .deps_verify = deps_verify,
            .build_options = build_options,
        };
    }

    pub fn createExecutable(self: *Compiler) *std.Build.Step.Compile {
        const exe = self.b.addExecutable(.{
            .name = "wizdns",
            .root_module = self.b.createModule(.{
                .root_source_file = self.b.path("src/main.zig"),
                .target = self.target,
                .optimize = self.selected_optimize,
            }),
        });

        configureCompileArtifact(exe, self.target.result, self.config);
        self.configureProductionModule(exe.root_module, self.selected_optimize, true);
        if (self.sysroot.ready) |ready| exe.step.dependOn(ready);
        if (self.deps_verify) |verify| exe.step.dependOn(verify);
        return exe;
    }

    pub fn createTestExecutable(
        self: *Compiler,
        name: []const u8,
        runner_path: std.Build.LazyPath,
        optimize: std.lang.Optimize,
        timeout: u32,
        filters: []const []const u8,
    ) *std.Build.Step.Compile {
        const wizdns_module = self.b.createModule(.{
            .root_source_file = self.getTestPublicRoot(),
            .target = self.target,
            .optimize = optimize,
        });
        self.configureProductionModule(wizdns_module, optimize, false);

        const runner_module = self.b.createModule(.{
            .root_source_file = runner_path,
            .target = self.target,
            .optimize = optimize,
            .link_libc = true,
        });
        runner_module.addImport("wizdns", wizdns_module);
        self.configureLinkage(runner_module);

        const test_compile = self.b.addTest(.{
            .name = name,
            .root_module = runner_module,
            .filters = filters,
            .test_runner = configureTestRunner(self.b, runner_module, name, timeout, true),
        });
        configureStaticLinkage(test_compile, self.target.result);
        if (self.sysroot.ready) |ready| test_compile.step.dependOn(ready);
        if (self.deps_verify) |verify| test_compile.step.dependOn(verify);
        return test_compile;
    }

    /// Dependency-free platform/runtime tests share the same source facade without linking third-party protocol libraries.
    pub fn createEventTestExecutable(
        self: *Compiler,
        runner_path: std.Build.LazyPath,
        timeout: u32,
        filters: []const []const u8,
    ) *std.Build.Step.Compile {
        const api = self.b.createModule(.{
            .root_source_file = self.getTestPublicRoot(),
            .target = self.target,
            .optimize = .debug,
        });
        if (self.getWindowsEventBindings(.debug)) |win_events| {
            api.addImport("c_windows_events", win_events);
        }
        if (self.target.result.os.tag == .macos) {
            if (self.sysroot.path) |path| addMacOSSysrootIncludePaths(self.b, api, path);
        }

        const root = self.b.createModule(.{
            .root_source_file = runner_path,
            .target = self.target,
            .optimize = .debug,
            .link_libc = true,
        });
        root.addImport("wizdns", api);
        if (self.target.result.os.tag == .macos) {
            if (self.sysroot.path) |path| addMacOSSysrootSearchPaths(self.b, root, path);
        }
        linkPlatformLibraries(root, self.target.result);

        const compile = self.b.addTest(.{
            .name = "test-events",
            .root_module = root,
            .filters = filters,
            .test_runner = configureTestRunner(self.b, root, "test-events", timeout, true),
        });
        configureStaticLinkage(compile, self.target.result);
        if (self.sysroot.ready) |ready| compile.step.dependOn(ready);
        return compile;
    }

    fn getTestPublicRoot(self: *Compiler) std.Build.LazyPath {
        if (self.test_public_root) |existing| return existing;
        const write_files = self.b.addWriteFiles();
        _ = write_files.addCopyDirectory(self.b.path("src"), "src", .{});
        _ = write_files.addCopyFile(self.b.path("tests/internals/root.zig"), "wizdns_internals.zig");
        const root = write_files.add(
            "wizdns_test_public.zig",
            "const public = @import(\"src/mod.zig\");\n" ++
                "pub const platform = public.platform;\n" ++
                "pub const resources = public.resources;\n" ++
                "pub const wire = public.wire;\n" ++
                "pub const observability = public.observability;\n" ++
                "pub const cache = public.cache;\n" ++
                "pub const config = public.config;\n" ++
                "pub const rules = public.rules;\n" ++
                "pub const upstream = public.upstream;\n" ++
                "pub const query = public.query;\n" ++
                "pub const ingress = public.ingress;\n" ++
                "pub const runtime = public.runtime;\n" ++
                "pub const internals = @import(\"wizdns_internals.zig\");\n",
        );
        self.test_public_root = root;
        return root;
    }

    fn getTranslatedBindings(self: *Compiler, optimize: std.lang.Optimize) TranslatedBindingModules {
        if (optimize == .debug) {
            if (self.bindings_debug) |cached| return cached;
            const created = self.createTranslatedBindingModules(.debug);
            self.bindings_debug = created;
            if (self.selected_optimize == .debug) self.bindings_selected = created;
            return created;
        }
        if (self.bindings_selected) |cached| return cached;
        const created = self.createTranslatedBindingModules(optimize);
        self.bindings_selected = created;
        return created;
    }

    fn getWindowsEventBindings(self: *Compiler, optimize: std.lang.Optimize) ?*std.Build.Module {
        if (self.target.result.os.tag != .windows) return null;
        if (optimize == .debug) {
            if (self.windows_events_debug) |cached| return cached;
            const created = self.createWindowsEventBindings(.debug);
            self.windows_events_debug = created;
            if (self.selected_optimize == .debug) self.windows_events_selected = created;
            return created;
        }
        if (self.windows_events_selected) |cached| return cached;
        const created = self.createWindowsEventBindings(optimize);
        self.windows_events_selected = created;
        return created;
    }

    fn createWindowsEventBindings(self: *Compiler, optimize: std.lang.Optimize) *std.Build.Module {
        const translate = self.b.addTranslateC(.{
            .root_source_file = self.b.path("src/platform/bindings/translate_c/windows_events.h"),
            .target = self.target,
            .optimize = optimize,
        });
        return translate.createModule();
    }

    fn createTranslatedBindingModules(self: *Compiler, optimize: std.lang.Optimize) TranslatedBindingModules {
        return .{
            .pcre2 = self.createTranslatedBindingModule(optimize, .pcre2),
            .nghttp3 = self.createTranslatedBindingModule(optimize, .nghttp3),
            .ngtcp2 = self.createTranslatedBindingModule(optimize, .ngtcp2),
        };
    }

    fn createTranslatedBindingModule(self: *Compiler, optimize: std.lang.Optimize, binding: TranslatedBinding) *std.Build.Module {
        const translate_c = self.b.addTranslateC(.{
            .root_source_file = self.b.path(switch (binding) {
                .pcre2 => "src/platform/bindings/translate_c/pcre2.h",
                .nghttp3 => "src/platform/bindings/translate_c/nghttp3.h",
                .ngtcp2 => "src/platform/bindings/translate_c/ngtcp2.h",
            }),
            .target = self.target,
            .optimize = optimize,
        });

        if (self.sysroot.ready) |ready| translate_c.step.dependOn(ready);
        if (self.deps_verify) |verify| translate_c.step.dependOn(verify);

        if (self.config.use_local_deps) {
            translate_c.addIncludePath(self.b.path(self.b.pathJoin(&.{ self.config.local_deps_path, "include" })));
        }
        translate_c.addIncludePath(self.b.path("src/platform/bindings/shims"));

        if (self.target.result.os.tag == .macos) {
            if (self.sysroot.path) |sysroot| {
                translate_c.addSystemIncludePath(self.b.graph.cwdRelativePath(self.b.fmt("{s}/usr/include", .{sysroot})));
                translate_c.addSystemIncludePath(self.b.graph.cwdRelativePath(self.b.fmt("{s}/usr/include/c++/v1", .{sysroot})));
            }
            if (!self.config.use_local_deps and targets.isNative(self.target.result, self.b.graph.host.result)) {
                addNativeHomebrewIncludePathsToTranslateC(self.b, translate_c, self.target.result.cpu.arch);
            }
        }
        return translate_c.createModule();
    }

    fn configureProductionModule(self: *Compiler, module: *std.Build.Module, optimize: std.lang.Optimize, link_libs: bool) void {
        module.addOptions("build_options", self.build_options);
        if (self.config.use_local_deps) {
            module.addIncludePath(self.b.path(self.b.pathJoin(&.{ self.config.local_deps_path, "include" })));
        }
        module.addIncludePath(self.b.path("src/platform/bindings/shims"));

        if (self.target.result.os.tag == .macos) {
            if (self.sysroot.path) |sysroot| {
                if (link_libs) {
                    addMacOSSysrootSearchPaths(self.b, module, sysroot);
                } else {
                    addMacOSSysrootIncludePaths(self.b, module, sysroot);
                }
            }
        }

        const bindings = self.getTranslatedBindings(optimize);
        module.addImport("c_pcre2", bindings.pcre2);
        module.addImport("c_nghttp3", bindings.nghttp3);
        module.addImport("c_ngtcp2", bindings.ngtcp2);
        if (self.getWindowsEventBindings(optimize)) |win_events| {
            module.addImport("c_windows_events", win_events);
        }

        if (link_libs) {
            module.link_libc = true;
            self.configureLinkage(module);
        }
    }

    fn configureLinkage(self: *Compiler, module: *std.Build.Module) void {
        if (self.target.result.os.tag == .macos) {
            if (self.sysroot.path) |sysroot| addMacOSSysrootLibPaths(self.b, module, sysroot);
        }
        if (self.config.use_local_deps) {
            module.addLibraryPath(self.b.path(self.b.pathJoin(&.{ self.config.local_deps_path, "lib" })));
        }
        linkDependencies(self.b, module, self.target.result, self.config);
    }
};

pub fn configureTestRunner(b: *std.Build, root: *std.Build.Module, suite_name: []const u8, timeout: u32, init_winsock: bool) std.Build.Step.Compile.TestRunner {
    const limits = b.addOptions();
    limits.addOption([]const u8, "suite_name", suite_name);
    limits.addOption(u32, "timeout_seconds", timeout);
    limits.addOption(bool, "init_winsock", init_winsock);
    root.addOptions("test_limits", limits);
    root.addAnonymousImport("process_scope", .{ .root_source_file = b.path("tests/support/platform/process_scope.zig"), .link_libc = true });
    return .{ .path = b.path("tests/support/core/runner.zig"), .mode = .simple };
}

fn nativeHomebrewPrefix(arch: std.Target.Cpu.Arch) []const u8 {
    return if (arch == .aarch64) "/opt/homebrew" else "/usr/local";
}

fn addNativeHomebrewIncludePathsToTranslateC(b: *std.Build, translate_c: *std.Build.Step.TranslateC, arch: std.Target.Cpu.Arch) void {
    const prefix = nativeHomebrewPrefix(arch);
    translate_c.addSystemIncludePath(b.graph.cwdRelativePath(b.fmt("{s}/include", .{prefix})));
    for ([_][]const u8{ "boringssl", "pcre2", "nghttp2", "ngtcp2", "nghttp3" }) |library| {
        translate_c.addSystemIncludePath(b.graph.cwdRelativePath(b.fmt("{s}/opt/{s}/include", .{ prefix, library })));
    }
}

fn addNativeHomebrewPaths(b: *std.Build, module: *std.Build.Module, arch: std.Target.Cpu.Arch) void {
    const prefix = nativeHomebrewPrefix(arch);
    module.addLibraryPath(b.graph.cwdRelativePath(b.fmt("{s}/lib", .{prefix})));
    module.addIncludePath(b.graph.cwdRelativePath(b.fmt("{s}/include", .{prefix})));
    for ([_][]const u8{ "boringssl", "pcre2", "nghttp2", "ngtcp2", "nghttp3" }) |library| {
        module.addLibraryPath(b.graph.cwdRelativePath(b.fmt("{s}/opt/{s}/lib", .{ prefix, library })));
        module.addIncludePath(b.graph.cwdRelativePath(b.fmt("{s}/opt/{s}/include", .{ prefix, library })));
    }
}

fn configureCompileArtifact(exe: *std.Build.Step.Compile, target: std.Target, config: BuildConfig) void {
    exe.root_module.strip = config.strip;
    const supports_lto = target.os.tag != .macos and target.os.tag != .windows;
    if (config.lto == true and !supports_lto) {
        const failure = exe.step.owner.addFail("-Dlto=true is unsupported for macOS and Windows; use -Dlto=false or leave it unset");
        exe.step.dependOn(&failure.step);
    }
    const lto = config.lto orelse (supports_lto and exe.root_module.optimize.? != .debug);
    exe.lto = if (lto and supports_lto) .full else .none;

    configureStaticLinkage(exe, target);
}

fn configureStaticLinkage(artifact: *std.Build.Step.Compile, target: std.Target) void {
    if (isFullyStatic(target)) {
        artifact.linkage = .static;
        artifact.pie = false;
    }
}

fn linkPlatformLibraries(module: *std.Build.Module, target: std.Target) void {
    if (target.os.tag == .windows) {
        for ([_][]const u8{ "ws2_32", "iphlpapi", "bcrypt", "mingwex", "moldname" }) |name| {
            module.linkSystemLibrary(name, .{ .use_pkg_config = .no, .search_strategy = .mode_first });
        }
    }
}

fn linkDependencies(b: *std.Build, module: *std.Build.Module, target: std.Target, config: BuildConfig) void {
    linkPlatformLibraries(module, target);

    if (config.use_local_deps) {
        const lib_path = b.pathJoin(&.{ config.local_deps_path, "lib" });
        for ([_][]const u8{ "ssl", "crypto", "nghttp2", "ngtcp2", "ngtcp2_crypto_boringssl", "nghttp3", "pcre2-8" }) |name| {
            module.addObjectFile(b.path(b.fmt("{s}/lib{s}.a", .{ lib_path, name })));
        }
    } else {
        if (target.os.tag == .macos and targets.isNative(target, b.graph.host.result)) {
            addNativeHomebrewPaths(b, module, target.cpu.arch);
        }
        // The translated headers and QUIC callers require the BoringSSL ABI.
        for ([_][]const u8{ "ssl", "crypto", "nghttp2", "ngtcp2", "ngtcp2_crypto_boringssl", "nghttp3", "pcre2-8" }) |name| {
            linkSystemLibrary(module, name);
        }
    }
    linkSystemLibrary(module, if (target.os.tag == .macos or target.os.tag == .freebsd) "c++" else "stdc++");
}

fn addMacOSSysrootIncludePaths(b: *std.Build, module: *std.Build.Module, sysroot: []const u8) void {
    module.addIncludePath(b.graph.cwdRelativePath(b.fmt("{s}/usr/include", .{sysroot})));
    module.addIncludePath(b.graph.cwdRelativePath(b.fmt("{s}/usr/include/c++/v1", .{sysroot})));
}

fn addMacOSSysrootLibPaths(b: *std.Build, module: *std.Build.Module, sysroot: []const u8) void {
    module.addLibraryPath(b.graph.cwdRelativePath(b.fmt("{s}/usr/lib", .{sysroot})));
    module.addLibraryPath(b.graph.cwdRelativePath(b.fmt("{s}/usr/lib/system", .{sysroot})));
    module.addFrameworkPath(b.graph.cwdRelativePath(b.fmt("{s}/System/Library/Frameworks", .{sysroot})));
}

fn addMacOSSysrootSearchPaths(b: *std.Build, module: *std.Build.Module, sysroot: []const u8) void {
    addMacOSSysrootIncludePaths(b, module, sysroot);
    addMacOSSysrootLibPaths(b, module, sysroot);
}

fn linkSystemLibrary(module: *std.Build.Module, name: []const u8) void {
    module.linkSystemLibrary(name, .{ .search_strategy = .mode_first });
}
