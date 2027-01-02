// Registers host build-system, module, event, integration and public-network test suites.
const std = @import("std");
const compilation = @import("compilation.zig");
const build_steps = @import("build_steps.zig");
const targets = @import("targets.zig");
const HostTools = @import("tools.zig").HostTools;

const ScanRoot = struct {
    dir_path: []const u8,
    recursive: bool,
};

const SuiteSpec = struct {
    name: []const u8,
    title: []const u8,
    details: []const u8,
    scan_roots: []const ScanRoot,
};

const GeneratedRunners = struct {
    modules: std.Build.LazyPath,
    cases: std.Build.LazyPath,
    network: std.Build.LazyPath,
    benchmark: std.Build.LazyPath,
    events: std.Build.LazyPath,
    build: std.Build.LazyPath,
};

const modules_suite = SuiteSpec{
    .name = "modules",
    .title = "modules：默认执行的源码外部测试集合（不出网、确定性）。",
    .details = "由 build_support/tests.zig 在构建时自动生成，请勿手工维护。",
    .scan_roots = &.{
        .{ .dir_path = "tests/modules", .recursive = true },
        .{ .dir_path = "tests/checks", .recursive = false },
    },
};

const cases_suite = SuiteSpec{
    .name = "cases",
    .title = "cases：本地真实二进制合同测试集合。",
    .details = "由 build_support/tests.zig 在构建时自动生成；通过 test_paths 提供被测二进制路径。",
    .scan_roots = &.{
        .{ .dir_path = "tests/cases/suites", .recursive = false },
    },
};

const network_suite = SuiteSpec{
    .name = "network",
    .title = "network：需要公网的 canary 测试集合。",
    .details = "由 build_support/tests.zig 在构建时自动生成。",
    .scan_roots = &.{
        .{ .dir_path = "tests/network", .recursive = false },
    },
};

const events_suite = SuiteSpec{
    .name = "events",
    .title = "events: selected-target platform and owner lifecycle tests without third-party dependencies.",
    .details = "Generated subset of existing module tests; cross-compilation is not native validation.",
    .scan_roots = &.{
        .{ .dir_path = "tests/modules/events", .recursive = true },
    },
};

const build_suite = SuiteSpec{
    .name = "build",
    .title = "Native offline build-system regressions.",
    .details = "Generated from tests/build.",
    .scan_roots = &.{
        .{ .dir_path = "tests/build", .recursive = false },
    },
};

pub fn register(
    b: *std.Build,
    compiler: *compilation.Compiler,
    tools: HostTools,
    selected_install_step: *std.Build.Step,
    selected_bin_path: std.Build.LazyPath,
    timeout: u32,
    filters: []const []const u8,
) void {
    const generated_runners = generateTestRunners(b);
    const can_run_selected = targets.canExecuteOnHost(compiler.target.result, b.graph.host.result);
    const foreign_reason = b.fmt(
        "Cannot run target {s} on host {s}; use a matching native runner",
        .{ targets.targetTriple(b, compiler.target.result), targets.targetTriple(b, b.graph.host.result) },
    );

    // 1. Host offline build-system regressions
    const build_test_step = b.step("test-build-system", "Run build-system regressions on the host (debug; offline; dependencies/SDK/package/cleanup)");
    const build_module = b.createModule(.{
        .root_source_file = generated_runners.build,
        .target = b.graph.host,
        .optimize = .debug,
        .link_libc = true,
    });
    const test_tools = b.addWriteFiles();
    _ = test_tools.addCopyDirectory(b.path("build_support"), "build_support", .{});
    const api = test_tools.add(
        "build_support/test_api.zig",
        "pub const host_io = @import(\"host_io.zig\");\n" ++
            "pub const deps_manifest = @import(\"deps_manifest.zig\");\n" ++
            "pub const sdk_tool = @import(\"sdk_tool.zig\");\n",
    );
    build_module.addImport("build_tools", b.createModule(.{
        .root_source_file = api,
        .target = b.graph.host,
        .optimize = .debug,
    }));
    const build_paths = b.addOptions();
    build_paths.addOption([]const u8, "root", build_steps.rootPath(b, "."));
    build_paths.addOptionPath("zig", .zig_exe);
    build_paths.addOptionPath("package", tools.package.getEmittedBin());
    build_paths.addOptionPath("deps_tool", tools.deps.getEmittedBin());
    build_paths.addOptionPath("zig_tool", tools.zig_tool.getEmittedBin());
    build_paths.addOptionPath("sdk_tool", tools.sdk.getEmittedBin());
    const cmake_fixture = b.addExecutable(.{
        .name = "cmake-fixture",
        .root_module = b.createModule(.{
            .root_source_file = b.path("tests/build/fixtures/dependency_cmake.zig"),
            .target = b.graph.host,
            .optimize = .debug,
        }),
    });
    build_paths.addOptionPath("cmake_fixture", cmake_fixture.getEmittedBin());
    build_module.addOptions("build_test_paths", build_paths);

    const build_compile = b.addTest(.{
        .name = "test-build-system",
        .root_module = build_module,
        .filters = filters,
        .test_runner = compilation.configureTestRunner(b, build_module, "test-build-system", timeout, false),
    });

    // 2. Dependency-free event tests (selected target, Debug)
    const events_compile = compiler.createEventTestExecutable(generated_runners.events, timeout, filters);
    const events_step = b.step("test-events", "Compile and run selected-target event/owner tests (debug; no protocol libraries)");

    // 3. Module tests and source checks (selected target, selected optimize)
    const modules_compile = compiler.createTestExecutable("test-modules", generated_runners.modules, compiler.selected_optimize, timeout, filters);
    const test_step = b.step("test", "Run selected-target module tests and source checks (requires dependencies; no public network)");

    // 4. Local process integration & public-network canaries (Debug harness + selected binary)
    const cases_step = b.step("test-integration", "Build selected binary and run local process integration tests (debug harness; no public network)");
    const network_step = b.step("test-network", "Build selected binary and run public-service canaries (debug harness; requires internet)");
    const process_paths = b.addOptions();
    process_paths.addOptionPathUntracked("binary", selected_bin_path);
    process_paths.addOption([]const u8, "version", compiler.config.version);

    const cases_compile = compiler.createTestExecutable("test-integration", generated_runners.cases, .debug, timeout, filters);
    const network_compile = compiler.createTestExecutable("test-network", generated_runners.network, .debug, timeout, filters);
    const suites = [_]struct {
        step: *std.Build.Step,
        compile: *std.Build.Step.Compile,
        name: []const u8,
    }{
        .{ .step = build_test_step, .compile = build_compile, .name = "run host build-system tests" },
        .{ .step = events_step, .compile = events_compile, .name = "run event tests" },
        .{ .step = test_step, .compile = modules_compile, .name = "run module tests" },
        .{ .step = cases_step, .compile = cases_compile, .name = "run integration tests" },
        .{ .step = network_step, .compile = network_compile, .name = "run network tests" },
    };
    const all_step = b.step("test-all", "Run all five test suites (requires internet for test-network)");
    // Concurrent filtered builds can share the same local cache.
    var filter_id: u64 = 0;
    for (filters) |filter| filter_id = std.hash.Wyhash.hash(filter_id, filter);
    var reports: [suites.len - 1]std.Build.LazyPath = undefined;
    for (suites, 0..) |suite, i| {
        const needs_binary = suite.step == cases_step or suite.step == network_step;
        const can_run = suite.step == build_test_step or can_run_selected;
        if (needs_binary) suite.compile.root_module.addOptions("test_paths", process_paths);
        const run = addSuiteRun(b, suite.compile, suite.name, can_run, foreign_reason);
        if (needs_binary) run.step.dependOn(selected_install_step);
        suite.step.dependOn(&run.step);
        if (filters.len == 0) {
            all_step.dependOn(suite.step);
            continue;
        }

        // Only the final suite decides whether a filter missed the entire aggregate.
        const aggregate = addSuiteRun(b, suite.compile, suite.compile.name, can_run, foreign_reason);
        if (needs_binary) aggregate.step.dependOn(selected_install_step);
        if (i < reports.len) {
            reports[i] = aggregate.addPrefixedOutputFileArg("--match-report=", b.fmt("{s}-{x}.matched", .{ suite.compile.name, filter_id }));
        } else {
            for (reports) |report| aggregate.addPrefixedFileContentArg("--prior-match=", report);
            all_step.dependOn(&aggregate.step);
        }
    }

    const benchmark = compiler.createTestExecutable("bench", generated_runners.benchmark, compiler.selected_optimize, timeout, &.{"benchmark:"});
    benchmark.root_module.addOptions("test_paths", process_paths);
    const measure = b.step("bench", "Measure DNS proxy paths and modules locally (zig build bench -- --help)");
    const run = b.addSystemCommand(if (b.graph.host.result.os.tag == .windows) &.{ "py", "-3" } else &.{"python3"});
    run.setCwd(b.path("."));
    run.setName("run benchmarks");
    run.stdio = .inherit;
    run.has_side_effects = true;
    run.addFileArg(b.path("tests/bench/report.py"));
    run.addFileArg(selected_bin_path);
    run.addFileArg(benchmark.getEmittedBin());
    run.addArg(@tagName(compiler.selected_optimize));
    run.addArg(@import("builtin").zig_version_string);
    run.addPassthruArgs();
    run.step.dependOn(selected_install_step);
    if (!can_run_selected) run.step.dependOn(&b.addFail(foreign_reason).step);
    measure.dependOn(&run.step);

    // Only the listener ledger runs an instrumented executable.
    const probe_paths = b.addOptions();
    probe_paths.addOption([]const u8, "version", compiler.config.version);
    probe_paths.addOption([]const u8, "binary_env", "WIZDNS_LISTENER_PROBE_BIN");
    const probe = compiler.createTestExecutable("probe-listener", generated_runners.cases, .debug, timeout, filters);
    probe.root_module.addOptions("test_paths", probe_paths);
    const probe_run = addSuiteRun(b, probe, "measure instrumented listener", can_run_selected, foreign_reason);
    b.step("probe-listener", "Run listener_memory_ledger.py instrumentation").dependOn(&probe_run.step);
}

fn addSuiteRun(
    b: *std.Build,
    compile: *std.Build.Step.Compile,
    run_name: []const u8,
    can_run: bool,
    foreign_reason: []const u8,
) *std.Build.Step.Run {
    const run = b.addRunArtifact(compile);
    run.setCwd(b.path("."));
    run.setName(run_name);
    run.stdio = .inherit;
    run.has_side_effects = true;
    if (!can_run) {
        run.step.dependOn(&b.addFail(foreign_reason).step);
    }
    return run;
}

fn generateTestRunners(b: *std.Build) GeneratedRunners {
    const write_files = b.addWriteFiles();
    _ = write_files.addCopyDirectory(b.path("tests"), "tests", .{});
    return .{
        .modules = generateTestRunner(b, write_files, modules_suite),
        .cases = generateTestRunner(b, write_files, cases_suite),
        .benchmark = write_files.add("tests/runner_benchmark.zig", "test { _ = @import(\"bench/main.zig\"); }\n"),
        .network = generateTestRunner(b, write_files, network_suite),
        .events = generateTestRunner(b, write_files, events_suite),
        .build = generateTestRunner(b, write_files, build_suite),
    };
}

fn generateTestRunner(
    b: *std.Build,
    write_files: *std.Build.Step.WriteFile,
    suite: SuiteSpec,
) std.Build.LazyPath {
    var test_files: std.ArrayList([]const u8) = .empty;
    defer test_files.deinit(b.allocator);

    for (suite.scan_roots) |scan_root| {
        collectTestFiles(b, &test_files, scan_root.dir_path, scan_root.recursive);
    }

    if (test_files.items.len == 0) {
        std.debug.panic("No test files found for suite {s}", .{suite.name});
    }

    std.mem.sort([]const u8, test_files.items, {}, lessThanString);
    const content = renderGeneratedRunner(b, suite, test_files.items);
    return write_files.add(b.fmt("tests/runner_{s}.zig", .{suite.name}), content);
}

fn collectTestFiles(
    b: *std.Build,
    test_files: *std.ArrayList([]const u8),
    dir_path: []const u8,
    recursive: bool,
) void {
    b.dependOnDirectoryContents(b.path(dir_path));
    var dir = b.root.openDir(b.graph.io, dir_path, .{ .iterate = true }) catch |err| switch (err) {
        error.FileNotFound => std.debug.panic("Missing test directory: {s}", .{dir_path}),
        else => std.debug.panic("Open test directory {s}: {s}", .{ dir_path, @errorName(err) }),
    };
    defer dir.close(b.graph.io);

    var iter = dir.iterate();
    while (iter.next(b.graph.io) catch |err| std.debug.panic("Scan test directory {s}: {s}", .{ dir_path, @errorName(err) })) |entry| {
        switch (entry.kind) {
            .file => {
                if (!isZigTestFile(entry.name)) continue;
                const rel_path = b.fmt("{s}/{s}", .{ dir_path, entry.name });
                test_files.append(b.allocator, rel_path) catch @panic("OOM");
            },
            .directory => {
                if (!recursive) continue;
                collectTestFiles(b, test_files, b.fmt("{s}/{s}", .{ dir_path, entry.name }), true);
            },
            else => continue,
        }
    }
}

fn renderGeneratedRunner(
    b: *std.Build,
    suite: SuiteSpec,
    test_files: []const []const u8,
) []const u8 {
    var out: std.Io.Writer.Allocating = .init(b.allocator);
    out.writer.print("// {s}\n// {s}\ncomptime {{\n", .{ suite.title, suite.details }) catch @panic("OOM");
    for (test_files) |rel_path| {
        out.writer.print("    _ = @import(\"{f}\");\n", .{std.zig.fmtString(runnerImportPath(rel_path))}) catch @panic("OOM");
    }
    out.writer.writeAll("}\n") catch @panic("OOM");
    return out.toOwnedSlice() catch @panic("OOM");
}

fn runnerImportPath(rel_path: []const u8) []const u8 {
    const prefix = "tests/";
    if (!std.mem.startsWith(u8, rel_path, prefix)) {
        std.debug.panic("Test file path is outside tests/: {s}", .{rel_path});
    }
    return rel_path[prefix.len..];
}

fn isZigTestFile(name: []const u8) bool {
    return std.mem.startsWith(u8, name, "test_") and std.mem.endsWith(u8, name, ".zig");
}

fn lessThanString(_: void, lhs: []const u8, rhs: []const u8) bool {
    return std.mem.lessThan(u8, lhs, rhs);
}
