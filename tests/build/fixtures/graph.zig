// Verifies the production build graph invariants without running external tools.
const std = @import("std");
const project = @import("project.zig");
const targets = @import("build_support/targets.zig");

pub fn build(b: *std.Build) void {
    project.build(b);

    for ([_][]const u8{ "clean", "clean-deps", "clean-all" }) |name| {
        const run = findRun(&b.top_level_steps.get(name).?.step).?;
        std.debug.assert(run.argv.items[0] == .lazy_path);
        std.debug.assert(std.meta.eql(run.argv.items[0].lazy_path.lazy_path, std.Build.LazyPath.zig_exe));
    }
    const build_tests = testCompile(&findRun(&b.top_level_steps.get("test-build-system").?.step).?.step);
    const build_paths_source = build_tests.root_module.import_table.get("build_test_paths").?.root_source_file.?;
    const path_options = b.graph.generated_files.items[@backingInt(build_paths_source.generated.index)].cast(std.Build.Step.Options).?;
    var has_zig_path = false;
    for (path_options.files.items) |file| has_zig_path = has_zig_path or std.meta.eql(file.path, std.Build.LazyPath.zig_exe);
    std.debug.assert(has_zig_path);

    for ([_][]const u8{ "test-build-system", "test", "test-events", "test-integration", "test-network" }) |name| {
        const run = findRun(&b.top_level_steps.get(name).?.step) orelse @panic("test suite must have a Run step");
        std.debug.assert(run.has_side_effects);
        std.debug.assert(run.cwd != null and run.cwd.? == .src_path);
        std.debug.assert(run.cwd.?.src_path.owner == b);
        std.debug.assert(std.mem.eql(u8, run.cwd.?.src_path.sub_path, "."));
    }

    const format = b.top_level_steps.get("format").?.step.dependencies.items[0].cast(std.Build.Step.Fmt).?;
    format.paths = b.pathList(&.{"format_fixture.zig"});
    checkConfigInstall(&b.top_level_steps.get("build").?.step);

    const expected_cpu = b.option([]const u8, "expected-cpu", "Expected selected CPU model");
    if (b.option(bool, "expected-full-static", "Require full-static product linkage") orelse false) {
        std.debug.assert(selectedCompile(&b.top_level_steps.get("build").?.step).?.linkage == .static);
    }
    const expected_sysroot = if (b.option([]const u8, "expected-sysroot", "Expected shared absolute SDK path")) |path|
        b.graph.cwdRelativePath(path).relative.sub_path
    else
        null;

    checkLinkage(&b.top_level_steps.get("build").?.step, expected_cpu);
    const selected = selectedCompile(&b.top_level_steps.get("build").?.step).?.root_module.resolved_target.?.result;
    const host = b.graph.host.result;

    if (b.option(bool, "expected-native", "Expect the build host OS CPU and ABI") orelse false) {
        std.debug.assert(targets.isNative(selected, host));
        std.debug.assert(std.mem.eql(u8, selected.cpu.model.name, host.cpu.model.name));
        std.debug.assert(selected.cpu.features.eql(host.cpu.features));
    }

    // Verify host-execution gating matches canExecuteOnHost (e.g. Linux musl runs on Linux gnu; foreign OS/arch fails).
    const can_run = targets.canExecuteOnHost(selected, host);
    for ([_][]const u8{ "test", "test-events", "test-integration", "test-network", "probe-listener" }) |name| {
        const has_fail = hasStepFail(&b.top_level_steps.get(name).?.step);
        std.debug.assert(has_fail == !can_run);
    }
    // Host build-system tests are always runnable on host regardless of -Dtarget.
    std.debug.assert(!hasStepFail(&b.top_level_steps.get("test-build-system").?.step));

    const target_name = targets.platformDirName(b, selected);
    const triple = targets.targetTriple(b, selected);
    for ([_][]const u8{ "deps-resolve", "deps-fetch" }, [_][]const u8{ "resolve", "fetch" }) |name, command| {
        var count: usize = 0;
        checkTargetRuns(&b.top_level_steps.get(name).?.step, command, null, null, null, &count);
        std.debug.assert(count == 1);
    }
    for ([_][]const u8{ "deps", "deps-fingerprint", "deps-verify" }, [_][]const u8{ "build", "fingerprint", "verify" }) |name, command| {
        var count: usize = 0;
        checkTargetRuns(&b.top_level_steps.get(name).?.step, command, target_name, triple, expected_sysroot, &count);
        std.debug.assert(count == 1);
    }

    // deps-fetch must NOT implicitly re-run deps-resolve.
    var fetch_has_resolve: usize = 0;
    checkTargetRuns(&b.top_level_steps.get("deps-fetch").?.step, "resolve", null, null, null, &fetch_has_resolve);
    std.debug.assert(fetch_has_resolve == 0);

    var packages: usize = 0;
    checkTargetRuns(&b.top_level_steps.get("package").?.step, target_name, null, null, null, &packages);
    std.debug.assert(packages == 1);
    const package_run = findRun(&b.top_level_steps.get("package").?.step).?;
    std.debug.assert(package_run.has_side_effects);
    std.debug.assert(package_run.argv.items.len == 3);
    const package_input = package_run.argv.items[2];
    std.debug.assert(package_input == .decorated_directory);
    std.debug.assert(std.meta.eql(package_input.decorated_directory.lazy_path, b.graph.path(.install_bin, "")));
    std.debug.assert(std.mem.indexOfScalar(*std.Build.Step, package_run.step.dependencies.items, &b.top_level_steps.get("build").?.step) != null);

    const managed_sdk = selected.os.tag == .macos and !targets.isNative(selected, host) and expected_sysroot == null;
    for ([_][]const u8{ "deps-fetch", "deps", "deps-fingerprint", "deps-verify", "build", "test", "test-events" }) |name| {
        var sdks: usize = 0;
        checkTargetRuns(&b.top_level_steps.get(name).?.step, "--arch", if (selected.cpu.arch == .x86_64) "x86_64" else "arm64", null, null, &sdks);
        std.debug.assert((sdks != 0) == managed_sdk);
    }

    var process_paths: ?*std.Build.Module = null;
    for ([_][]const u8{ "test-integration", "test-network" }) |name| {
        const run = findRun(&b.top_level_steps.get(name).?.step).?;
        const compile = testCompile(&run.step);
        std.debug.assert(compile.root_module.optimize.? == .debug);
        const target = compile.root_module.resolved_target.?.result;
        std.debug.assert(targets.isNative(target, selected));
        const paths = compile.root_module.import_table.get("test_paths").?;
        if (process_paths) |previous| std.debug.assert(paths.root_source_file.?.generated.index == previous.root_source_file.?.generated.index);
        process_paths = paths;
        std.debug.assert(std.mem.indexOfScalar(*std.Build.Step, run.step.dependencies.items, &b.top_level_steps.get("build").?.step) != null);
    }

    const probe = testCompile(&b.top_level_steps.get("probe-listener").?.step);
    const probe_paths = probe.root_module.import_table.get("test_paths").?;
    std.debug.assert(probe_paths.root_source_file.?.generated.index != process_paths.?.root_source_file.?.generated.index);

    const measure = findRun(&b.top_level_steps.get("bench").?.step).?;
    std.debug.assert(measure.has_side_effects and measure.stdio == .inherit);
    std.debug.assert(measure.argv.items[measure.argv.items.len - 1] == .passthru);
    std.debug.assert(std.mem.indexOfScalar(*std.Build.Step, measure.step.dependencies.items, &b.top_level_steps.get("build").?.step) != null);
    const client = testCompile(&measure.step);
    std.debug.assert(client.root_module.optimize == selectedCompile(&b.top_level_steps.get("build").?.step).?.root_module.optimize);
    std.debug.assert(targets.isNative(client.root_module.resolved_target.?.result, selected));
    std.debug.assert(client.root_module.import_table.get("test_paths").?.root_source_file.?.generated.index == process_paths.?.root_source_file.?.generated.index);

    const event_run = findRun(&b.top_level_steps.get("test-events").?.step).?;
    const event_compile = testCompile(&event_run.step);
    std.debug.assert(event_compile.root_module.link_libcpp != true);
    std.debug.assert(event_compile.root_module.optimize.? == .debug);
    std.debug.assert(event_compile.test_runner.?.mode == .simple);
    std.debug.assert(event_compile.root_module.import_table.contains("process_scope"));
    std.debug.assert(event_compile.root_module.import_table.contains("test_limits"));
    // Event tests must honor musl static linkage too.
    checkLinkage(&event_compile.step, null);
    for (event_compile.root_module.link_objects.items) |object| {
        switch (object) {
            .static_path => @panic("event tests must not link third-party artifacts"),
            .system_lib => |lib| {
                for ([_][]const u8{ "ssl", "crypto", "nghttp2", "nghttp3", "ngtcp2", "pcre2-8" }) |name| {
                    std.debug.assert(!std.mem.eql(u8, lib.name, name));
                }
            },
            else => {},
        }
    }

    const all = &b.top_level_steps.get("test-all").?.step;
    const module_run = findRun(&b.top_level_steps.get("test").?.step).?;
    if (expected_sysroot) |sysroot| {
        std.debug.assert(selected.os.tag == .macos);
        checkSdkModule(b, selectedCompile(&b.top_level_steps.get("build").?.step).?.root_module, sysroot);
        checkSdkModule(b, testCompile(&module_run.step).root_module, sysroot);
        checkSdkModule(b, event_compile.root_module, sysroot);
    }

    if (build_tests.filters.len == 0) {
        std.debug.assert(all.dependencies.items.len == 5);
        for ([_][]const u8{ "test-build-system", "test-events", "test", "test-integration", "test-network" }) |name| {
            std.debug.assert(std.mem.indexOfScalar(*std.Build.Step, all.dependencies.items, &b.top_level_steps.get(name).?.step) != null);
        }
    } else {
        const final = findRun(all).?;
        std.debug.assert(testCompile(&final.step) == testCompile(&b.top_level_steps.get("test-network").?.step));
        for ([_][]const u8{ "test-build-system", "test-events", "test", "test-integration" }) |name| {
            const expected = testCompile(&b.top_level_steps.get(name).?.step);
            for (final.step.dependencies.items) |dep| {
                if (dep.cast(std.Build.Step.Run) != null and testCompile(dep) == expected) break;
            } else @panic("missing suite match report");
        }
    }

    const expected_gate = b.option([]const u8, "expected-gate", "Expected dependency gate") orelse "none";
    const local_deps = !std.mem.eql(u8, expected_gate, "none");
    checkDependencyLinkage(selectedCompile(&b.top_level_steps.get("build").?.step).?.root_module, local_deps);
    checkDependencyLinkage(testCompile(&module_run.step).root_module, local_deps);

    // Verify TranslateC steps also depend on deps_verify when local-deps is enabled.
    checkTranslateCGate(&b.top_level_steps.get("build").?.step, expected_gate);

    // Cross-arch macOS with -Dlocal-deps=false must never inject host Homebrew paths.
    if (selected.os.tag == .macos and !local_deps and !targets.isNative(selected, host)) {
        const mod = selectedCompile(&b.top_level_steps.get("build").?.step).?.root_module;
        for (mod.lib_paths.items) |p| {
            if (p == .relative) {
                std.debug.assert(std.mem.indexOf(u8, p.relative.sub_path, "homebrew") == null);
                std.debug.assert(std.mem.indexOf(u8, p.relative.sub_path, "/usr/local") == null);
            }
        }
    }

    for ([_][]const u8{ "test", "test-integration", "test-network" }) |name| {
        checkLinkage(&b.top_level_steps.get(name).?.step, null);
        var count: usize = 0;
        checkGate(&b.top_level_steps.get(name).?.step, expected_gate, &count);
        std.debug.assert(count > 0);
    }
}

fn hasStepFail(step: *std.Build.Step) bool {
    if (step.cast(std.Build.Step.Fail) != null) return true;
    for (step.dependencies.items) |dep| {
        if (hasStepFail(dep)) return true;
    }
    return false;
}

fn selectedCompile(step: *std.Build.Step) ?*std.Build.Step.Compile {
    if (step.cast(std.Build.Step.Compile)) |compile| {
        if (std.mem.eql(u8, compile.name, "wizdns")) return compile;
    }
    for (step.dependencies.items) |dep| {
        if (selectedCompile(dep)) |compile| return compile;
    }
    return null;
}

fn findRun(step: *std.Build.Step) ?*std.Build.Step.Run {
    if (step.cast(std.Build.Step.Run)) |run| return run;
    for (step.dependencies.items) |dep| if (findRun(dep)) |run| return run;
    return null;
}

fn findTestCompile(step: *std.Build.Step) ?*std.Build.Step.Compile {
    if (step.cast(std.Build.Step.Compile)) |compile| if (compile.kind == .@"test") return compile;
    for (step.dependencies.items) |dep| if (findTestCompile(dep)) |compile| return compile;
    return null;
}

fn testCompile(step: *std.Build.Step) *std.Build.Step.Compile {
    return findTestCompile(step) orelse @panic("suite must retain its test artifact dependency");
}

fn checkTargetRuns(step: *std.Build.Step, command: []const u8, name: ?[]const u8, triple: ?[]const u8, sysroot: ?[]const u8, count: *usize) void {
    if (step.cast(std.Build.Step.Run)) |run| {
        for (run.argv.items, 0..) |arg, index| {
            if (!std.mem.startsWith(u8, command, "--") and index != 1) continue;
            if (arg != .bytes or !std.mem.eql(u8, arg.bytes, command)) continue;
            const cwd = run.cwd orelse @panic("project tool requires an explicit working directory");
            std.debug.assert(cwd == .src_path and cwd.src_path.owner == run.step.owner and std.mem.eql(u8, cwd.src_path.sub_path, "."));
            // deps commands carry lock_path at index + 1 before target/triple/sysroot.
            const offset: usize = if (std.mem.eql(u8, command, "build") or std.mem.eql(u8, command, "fingerprint") or std.mem.eql(u8, command, "verify")) 2 else 1;
            if (name) |expected| std.debug.assert(std.mem.eql(u8, run.argv.items[index + offset].bytes, expected));
            if (triple) |expected| std.debug.assert(std.mem.eql(u8, run.argv.items[index + offset + 1].bytes, expected));
            if (sysroot) |expected| std.debug.assert(std.mem.eql(u8, run.argv.items[index + offset + 2].bytes, expected));
            if (std.mem.eql(u8, command, "build") and name != null) {
                const zig = run.argv.items[run.argv.items.len - 1];
                std.debug.assert(zig == .lazy_path and std.meta.eql(zig.lazy_path.lazy_path, std.Build.LazyPath.zig_exe));
            }
            count.* += 1;
            break;
        }
    }
    for (step.dependencies.items) |dep| checkTargetRuns(dep, command, name, triple, sysroot, count);
}

fn checkSdkModule(b: *std.Build, module: *std.Build.Module, sysroot: []const u8) void {
    for ([_][]const u8{ "usr/lib", "usr/lib/system" }) |suffix| {
        const expected = b.graph.cwdRelativePath(b.fmt("{s}/{s}", .{ sysroot, suffix })).relative;
        var found = false;
        for (module.lib_paths.items) |path| found = found or (path == .relative and path.relative.eql(expected));
        std.debug.assert(found);
    }
    const fw_expected = b.graph.cwdRelativePath(b.fmt("{s}/System/Library/Frameworks", .{sysroot})).relative;
    var fw_found = false;
    for (module.include_dirs.items) |include| {
        switch (include) {
            .framework_path, .framework_path_system => |path| {
                fw_found = fw_found or (path == .relative and path.relative.eql(fw_expected));
            },
            else => {},
        }
    }
    std.debug.assert(fw_found);
}

fn checkConfigInstall(step: *std.Build.Step) void {
    if (step.cast(std.Build.Step.InstallFile)) |install| {
        if (std.mem.eql(u8, install.dest_rel_path, "config.json")) {
            std.debug.assert(install.dir == .bin);
        }
    }
    for (step.dependencies.items) |dep| checkConfigInstall(dep);
}

fn checkLinkage(step: *std.Build.Step, expected_cpu: ?[]const u8) void {
    if (step.cast(std.Build.Step.Compile)) |compile| {
        if (std.mem.eql(u8, compile.name, "wizdns") or compile.kind == .@"test") {
            const target = compile.root_module.resolved_target.?.result;
            if (expected_cpu) |cpu| std.debug.assert(std.mem.eql(u8, cpu, target.cpu.model.name));
            const expected_static = target.os.tag == .linux and target.abi.isMusl();
            std.debug.assert((compile.linkage == .static) == expected_static);
        }
    }
    for (step.dependencies.items) |dep| checkLinkage(dep, expected_cpu);
}

fn checkGate(step: *std.Build.Step, expected: []const u8, count: *usize) void {
    if (step.cast(std.Build.Step.Compile)) |compile| {
        if (!std.mem.eql(u8, compile.name, "wizdns") and compile.kind != .@"test") return;
        count.* += 1;
        var found: ?[]const u8 = null;
        for (step.dependencies.items) |dep| {
            if (std.mem.startsWith(u8, dep.name, "verify-deps-")) {
                std.debug.assert(found == null);
                found = dep.name;
            }
        }
        if (!std.mem.eql(u8, found orelse "none", expected)) {
            std.debug.panic("{s}: expected dependency gate {s}, found {s}", .{ compile.name, expected, found orelse "none" });
        }
    }
    for (step.dependencies.items) |dep| checkGate(dep, expected, count);
}

fn checkTranslateCGate(step: *std.Build.Step, expected: []const u8) void {
    if (step.cast(std.Build.Step.TranslateC)) |tc| {
        var found: ?[]const u8 = null;
        for (tc.step.dependencies.items) |dep| {
            if (std.mem.startsWith(u8, dep.name, "verify-deps-")) found = dep.name;
        }
        if (!std.mem.eql(u8, found orelse "none", expected)) {
            std.debug.panic("TranslateC expected dependency gate {s}, found {s}", .{ expected, found orelse "none" });
        }
    }
    for (step.dependencies.items) |dep| checkTranslateCGate(dep, expected);
}

fn checkDependencyLinkage(module: *std.Build.Module, local_deps: bool) void {
    std.debug.assert(module.link_libcpp == true);
    var archives: usize = 0;
    for (module.link_objects.items) |object| {
        if (object == .static_path) {
            std.debug.assert(object.static_path == .src_path);
            archives += 1;
        }
        if (object == .system_lib and module.resolved_target.?.result.os.tag == .windows) {
            for ([_][]const u8{ "ws2_32", "iphlpapi", "bcrypt", "mingwex", "moldname" }) |name| {
                if (std.mem.eql(u8, object.system_lib.name, name)) std.debug.assert(object.system_lib.use_pkg_config == .no);
            }
        }
        if (object == .system_lib and local_deps) {
            for ([_][]const u8{ "ssl", "crypto", "nghttp2", "ngtcp2", "ngtcp2_crypto_boringssl", "nghttp3", "pcre2-8" }) |name| {
                std.debug.assert(!std.mem.eql(u8, object.system_lib.name, name));
            }
        }
    }
    std.debug.assert(archives == @as(usize, if (local_deps) 7 else 0));
}
