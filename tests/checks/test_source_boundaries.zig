// Source tree boundary and test layout checks.
const std = @import("std");

const CheckError = error{CheckFailed};
const max_file_size = 16 * 1024 * 1024;

const Rule = struct {
    root: []const u8,
    forbidden: []const []const u8,
    message: []const u8,
};

test "local build tooling does not depend on GitHub workflow configuration" {
    try forEachFile("build_support", true, struct {
        fn check(path: []const u8, content: []const u8) !void {
            if (!std.mem.endsWith(u8, path, ".zig")) return;
            if (std.mem.indexOf(u8, content, "GITHUB_") != null or std.mem.indexOf(u8, content, ".github/") != null) {
                return fail("{s}: workflow orchestration belongs outside local build tooling", .{path});
            }
        }
    }.check);
}

test "src dependency direction stays within declared layers" {
    try rejectDirectPlatformApisOutsidePlatform();

    const platform_forbidden = [_][]const u8{ "app", "ingress", "query", "rules", "resources", "upstream", "outbound", "cache", "config", "observability", "runtime", "wire", "transport" };
    const wire_forbidden = [_][]const u8{ "app", "ingress", "query", "rules", "resources", "upstream", "outbound", "cache", "config", "observability" };
    const runtime_forbidden = [_][]const u8{ "ingress", "query", "rules", "resources", "upstream", "outbound" };
    const config_forbidden = [_][]const u8{ "app", "ingress", "query", "rules", "resources", "upstream", "outbound", "cache", "observability", "transport" };
    const transport_forbidden = [_][]const u8{ "app", "ingress", "query", "rules", "resources", "upstream", "outbound", "cache", "config" };
    const observability_forbidden = [_][]const u8{ "app", "ingress", "query", "rules", "resources", "upstream", "outbound", "transport" };
    const business_forbidden = [_][]const u8{"app"};
    const outbound_forbidden = [_][]const u8{ "ingress", "query" };
    const upstream_forbidden = [_][]const u8{"ingress"};
    const rules_forbidden = [_][]const u8{ "ingress", "upstream", "outbound" };
    const resources_forbidden = [_][]const u8{ "ingress", "query", "upstream", "cache", "config", "rules", "outbound" };

    const rules = [_]Rule{
        .{ .root = "src/platform", .forbidden = &platform_forbidden, .message = "platform 层出现了向上层模块的反向依赖" },
        .{ .root = "src/wire", .forbidden = &wire_forbidden, .message = "wire 层不应依赖 application 业务模块" },
        .{ .root = "src/runtime", .forbidden = &runtime_forbidden, .message = "runtime 层不应依赖 application 业务模块" },
        .{ .root = "src/config", .forbidden = &config_forbidden, .message = "config 层不应依赖运行时业务、传输或可观测模块" },
        .{ .root = "src/transport", .forbidden = &transport_forbidden, .message = "transport 层不应依赖业务、缓存或配置模块" },
        .{ .root = "src/observability", .forbidden = &observability_forbidden, .message = "observability 层不应依赖应用业务或传输模块" },
        .{ .root = "src/ingress", .forbidden = &business_forbidden, .message = "业务层不应反向依赖 app 启动编排模块" },
        .{ .root = "src/query", .forbidden = &business_forbidden, .message = "业务层不应反向依赖 app 启动编排模块" },
        .{ .root = "src/rules", .forbidden = &business_forbidden, .message = "业务层不应反向依赖 app 启动编排模块" },
        .{ .root = "src/resources", .forbidden = &business_forbidden, .message = "业务层不应反向依赖 app 启动编排模块" },
        .{ .root = "src/cache", .forbidden = &business_forbidden, .message = "业务层不应反向依赖 app 启动编排模块" },
        .{ .root = "src/upstream", .forbidden = &business_forbidden, .message = "业务层不应反向依赖 app 启动编排模块" },
        .{ .root = "src/outbound", .forbidden = &business_forbidden, .message = "业务层不应反向依赖 app 启动编排模块" },
        .{ .root = "src/runtime", .forbidden = &business_forbidden, .message = "业务层不应反向依赖 app 启动编排模块" },
        .{ .root = "src/wire", .forbidden = &business_forbidden, .message = "业务层不应反向依赖 app 启动编排模块" },
        .{ .root = "src/outbound", .forbidden = &outbound_forbidden, .message = "outbound 层不应依赖 ingress/query" },
        .{ .root = "src/upstream", .forbidden = &upstream_forbidden, .message = "upstream 层不应依赖 ingress" },
        .{ .root = "src/rules", .forbidden = &rules_forbidden, .message = "rules 层不应依赖 ingress/upstream/outbound" },
        .{ .root = "src/resources", .forbidden = &resources_forbidden, .message = "resources 层不应依赖 ingress/query/upstream/cache/config/rules/outbound" },
    };

    for (rules) |rule| {
        try rejectForbiddenRelativeImports(rule);
    }

    try rejectOutboundDnsClientImports("src/config");
    try rejectOutboundDnsClientImports("src/resources");
    try rejectOutboundDnsClientImports("src/rules");
    try rejectBlockingUpstreamQueryOutsideUpstream();
}

test "src tree contains no production-side test hooks" {
    try forEachFile("src", true, struct {
        fn check(path: []const u8, content: []const u8) !void {
            if (!isSourceOrHeader(path)) return;
            const first_line = firstLine(content);
            if (!std.mem.startsWith(u8, first_line, "//")) {
                return fail("{s}: src 文件缺少文件功能注释", .{path});
            }

            if (isForbiddenSrcTestFile(path)) {
                return fail("{s}: src 目录不应放测试专用 Zig 文件", .{path});
            }

            if (std.mem.endsWith(u8, path, ".zig")) {
                if (try containsTestBlock(content)) return fail("{s}: src 目录不应包含 Zig test 块", .{path});
                if (try containsProductionTestHook(content)) return fail("{s}: src 目录不应包含测试专用接口或 std.testing", .{path});
                if (std.mem.startsWith(u8, path, "src/resources/") and std.mem.find(u8, content, "std.heap.page_allocator") != null) {
                    return fail("{s}: resources 分配必须服从调用方传入的 allocator", .{path});
                }
                if (std.mem.startsWith(u8, path, "src/ingress/doq/") and std.mem.find(u8, content, "pub const request_flow") != null) {
                    return fail("{s}: ingress doq 不应为测试导出 request_flow", .{path});
                }
                if (std.mem.find(u8, content, "free_data: bool") != null and std.mem.find(u8, content, "pub fn deinit") != null) {
                    return fail("{s}: 释放 API 不应使用布尔参数区分所有权", .{path});
                }
            }
        }
    }.check);

    const old_dirs = [_][]const u8{ "src/global", "src/protocol", "src/listeners", "src/upstreams" };
    for (old_dirs) |dir| {
        if (dirExists(dir)) {
            try forEachFile(dir, true, struct {
                fn check(path: []const u8, _: []const u8) !void {
                    if (std.mem.endsWith(u8, path, ".zig")) {
                        return fail("{s}: 旧源码目录不应继续保留 Zig 文件", .{path});
                    }
                }
            }.check);
        }
    }
}

test "test tree uses current suites and avoids stale entrypoints" {
    const old_dirs = [_][]const u8{ "tests/unit", "tests/integration", "tests/e2e", "tests/scripts" };
    for (old_dirs) |dir| {
        if (pathExists(dir)) return fail("{s}: 旧测试目录不应保留", .{dir});
    }

    const required_dirs = [_][]const u8{ "tests/modules", "tests/cases", "tests/network", "tests/checks", "tests/internals" };
    for (required_dirs) |dir| {
        if (!dirExists(dir)) return fail("{s}: 缺少测试目录", .{dir});
    }

    try forEachFile("tests", true, struct {
        fn check(path: []const u8, content: []const u8) !void {
            if (!std.mem.endsWith(u8, path, ".zig")) return;
            if (!std.mem.startsWith(u8, firstLine(content), "//")) {
                return fail("{s}: 测试文件缺少文件功能注释", .{path});
            }
        }
    }.check);

    for ([_][]const u8{ "tests/build", "tests/checks", "tests/cases/suites", "tests/network" }) |root| {
        try forEachFileWithContext(root, true, struct {
            fn check(path: []const u8, content: []const u8, scan_root: []const u8) !void {
                if (!std.mem.endsWith(u8, path, ".zig")) return;
                if (std.mem.indexOf(u8, path, "/fixtures/") != null) return;
                const name = std.Io.Dir.path.basename(path);
                const has_tests = try containsTestBlock(content);
                const entry = std.mem.startsWith(u8, name, "test_");
                if (entry and !has_tests) return fail("{s}: test_ entry contains no tests", .{path});
                if (has_tests and (!entry or !std.mem.eql(u8, std.Io.Dir.path.dirname(path).?, scan_root))) {
                    return fail("{s}: tests must use test_ names at the suite scan root", .{path});
                }
            }
        }.check, root);
    }
    try forEachFile("tests/modules", true, struct {
        fn check(path: []const u8, content: []const u8) !void {
            if (!std.mem.endsWith(u8, path, ".zig")) return;
            const entry = std.mem.startsWith(u8, std.Io.Dir.path.basename(path), "test_");
            if (entry != try containsTestBlock(content)) return fail("{s}: test_ naming does not match test blocks", .{path});
        }
    }.check);

    try rejectTestCasesInSupportDir("tests/internals");
    try rejectTestCasesInSupportDir("tests/support");
    try rejectTestCasesInSupportDir("tests/cases/support");
    try rejectTestCasesInSupportDir("tests/network/support");

    try rejectDirectSrcImports("tests/build", true);
    try rejectDirectSrcImports("tests/modules", true);
    try rejectDirectSrcImports("tests/support", true);
    try rejectDirectSrcImports("tests/cases", true);
    try rejectDirectSrcImports("tests/network", true);

    try rejectStaleTestEntrypoints("build.zig", false);
    try rejectStaleTestEntrypoints("build_support", true);
    try rejectStaleTestEntrypoints("tests", true);
}

test "test platform operations stay in the shared platform support layer" {
    for ([_][]const u8{ "tests/modules", "tests/cases", "tests/network", "tests/support" }) |root| {
        try forEachFile(root, true, struct {
            fn check(path: []const u8, content: []const u8) !void {
                if (!std.mem.endsWith(u8, path, ".zig")) return;
                if (std.mem.startsWith(u8, path, "tests/support/platform/")) return;
                if (try containsStdPlatformApi(content) or try containsNativeDeclaration(content)) {
                    return fail("{s}: reuse src platform compat or tests/support/platform for native operations", .{path});
                }
            }
        }.check);
    }
}

fn containsNativeDeclaration(content: []const u8) !bool {
    const source = try std.testing.allocator.dupeSentinel(u8, content, 0);
    defer std.testing.allocator.free(source);
    var tokens = std.zig.Tokenizer.init(source);
    while (true) {
        const token = tokens.next();
        switch (token.tag) {
            .eof => return false,
            .keyword_extern => return true,
            .builtin => {
                const name = source[token.loc.start..token.loc.end];
                if (std.mem.eql(u8, name, "@cImport") or std.mem.eql(u8, name, "@extern")) return true;
            },
            else => {},
        }
    }
}

test "test native declaration detector ignores comments and string fixtures" {
    try std.testing.expect(try containsNativeDeclaration("extern \"c\" fn fork() c_int;"));
    try std.testing.expect(try containsNativeDeclaration("const c = @cImport({});"));
    try std.testing.expect(try containsNativeDeclaration("const symbol = @extern(*u8, .{});"));
    try std.testing.expect(!try containsNativeDeclaration("// extern declarations\nconst text = \"extern\";"));
}

fn rejectDirectPlatformApisOutsidePlatform() !void {
    try forEachFile("src", true, struct {
        fn check(path: []const u8, content: []const u8) !void {
            if (!std.mem.endsWith(u8, path, ".zig")) return;
            if (std.mem.startsWith(u8, path, "src/platform/")) return;
            if (try containsStdPlatformApi(content)) {
                return fail("{s}: 非 platform 层直接使用了 std.posix/std.os/std.c", .{path});
            }
        }
    }.check);
}

fn rejectForbiddenRelativeImports(rule: Rule) !void {
    try forEachFileWithContext(rule.root, true, struct {
        fn check(path: []const u8, content: []const u8, active_rule: Rule) !void {
            if (!std.mem.endsWith(u8, path, ".zig")) return;
            var imports = try ImportIterator.init(content);
            defer imports.deinit();
            while (imports.next()) |import_path| {
                if (!std.mem.startsWith(u8, import_path, "../")) continue;
                const resolved = try resolveRelativeImport(std.testing.allocator, path, import_path);
                defer std.testing.allocator.free(resolved);
                for (active_rule.forbidden) |dir| {
                    if (pathStartsWithSrcDir(resolved, dir)) {
                        return fail("{s}: {s}: {s}", .{ path, active_rule.message, import_path });
                    }
                }
            }
        }
    }.check, rule);
}

fn rejectOutboundDnsClientImports(root: []const u8) !void {
    try forEachFile(root, true, struct {
        fn check(path: []const u8, content: []const u8) !void {
            if (!std.mem.endsWith(u8, path, ".zig")) return;
            if (std.mem.find(u8, content, "outbound/dns_client") != null or
                std.mem.find(u8, content, "dns_client/mod.zig") != null)
            {
                return fail("{s}: config/resources/rules 不应依赖 outbound dns_client 实现层", .{path});
            }
        }
    }.check);
}

fn rejectBlockingUpstreamQueryOutsideUpstream() !void {
    try forEachFile("src", true, struct {
        fn check(path: []const u8, content: []const u8) !void {
            if (!std.mem.endsWith(u8, path, ".zig")) return;
            if (std.mem.startsWith(u8, path, "src/upstream/")) return;
            if (std.mem.find(u8, content, "queryBlockingAllocCancelable(") != null) {
                return fail("{s}: blocking upstream 查询只能留在 upstream bootstrap/legacy 边界内", .{path});
            }
        }
    }.check);
}

fn rejectDirectSrcImports(root: []const u8, recursive: bool) !void {
    if (!dirExists(root)) return;
    try forEachFile(root, recursive, struct {
        fn check(path: []const u8, content: []const u8) !void {
            if (!std.mem.endsWith(u8, path, ".zig")) return;
            var imports = try ImportIterator.init(content);
            defer imports.deinit();
            while (imports.next()) |import_path| {
                if (std.mem.find(u8, import_path, "../") != null and std.mem.find(u8, import_path, "src/") != null) {
                    return fail("{s}: 测试文件不应绕过 wizdns.internals 直接相对导入 src", .{path});
                }
            }
        }
    }.check);
}

fn rejectTestCasesInSupportDir(root: []const u8) !void {
    if (!dirExists(root)) return;
    try forEachFile(root, true, struct {
        fn check(path: []const u8, _: []const u8) !void {
            const name = std.Io.Dir.path.basename(path);
            if (std.mem.startsWith(u8, name, "test_") and std.mem.endsWith(u8, name, ".zig")) {
                return fail("{s}: support/internals 目录不应放测试用例", .{path});
            }
        }
    }.check);
}

fn rejectStaleTestEntrypoints(root: []const u8, recursive: bool) !void {
    if (!pathExists(root)) return;
    try forEachFile(root, recursive, struct {
        fn check(path: []const u8, content: []const u8) !void {
            if (std.mem.eql(u8, path, "tests/checks/test_source_boundaries.zig")) return;
            if (!hasCheckableExtension(path)) return;
            const stale_patterns = [_][]const u8{
                "tests/unit",
                "tests/integration",
                "tests/e2e",
                "tests/scripts",
                "test-slow",
                "test-e2e",
                "test-script",
                "test_e2e_",
                "isStrictQuicE2EMode",
                "WIZDNS_TEST_QUIC_E2E_STRICT",
                "WIZDNS_TEST_E2E",
            };
            for (stale_patterns) |pattern| {
                if (std.mem.find(u8, content, pattern) != null) {
                    return fail("{s}: 旧测试入口或路径引用不应回流: {s}", .{ path, pattern });
                }
            }
        }
    }.check);
}

fn forEachFile(root: []const u8, recursive: bool, comptime callback: fn ([]const u8, []const u8) anyerror!void) !void {
    return forEachFileWithContext(root, recursive, struct {
        fn run(path: []const u8, content: []const u8, _: void) !void {
            return callback(path, content);
        }
    }.run, {});
}

fn forEachFileWithContext(root: []const u8, recursive: bool, comptime callback: anytype, context: anytype) !void {
    const cwd = std.Io.Dir.cwd();
    var dir = cwd.openDir(std.testing.io, root, .{ .iterate = true }) catch |err| switch (err) {
        error.FileNotFound => return,
        error.NotDir => return readFileAndCallWithContext(root, callback, context),
        else => |e| return e,
    };
    defer dir.close(std.testing.io);

    if (recursive) {
        var walker = try dir.walk(std.testing.allocator);
        defer walker.deinit();
        while (try walker.next(std.testing.io)) |entry| {
            if (entry.kind != .file) continue;
            const path = try std.testing.allocator.print("{s}/{s}", .{ root, entry.path });
            defer std.testing.allocator.free(path);
            try readFileAndCallWithContext(path, callback, context);
        }
    } else {
        var iter = dir.iterate();
        while (try iter.next(std.testing.io)) |entry| {
            if (entry.kind != .file) continue;
            const path = try std.testing.allocator.print("{s}/{s}", .{ root, entry.name });
            defer std.testing.allocator.free(path);
            try readFileAndCallWithContext(path, callback, context);
        }
    }
}

fn readFileAndCallWithContext(path: []const u8, comptime callback: anytype, context: anytype) !void {
    const content = try std.Io.Dir.cwd().readFileAlloc(std.testing.io, path, std.testing.allocator, .limited(max_file_size));
    defer std.testing.allocator.free(content);
    const normalized = try normalizePath(std.testing.allocator, path);
    defer std.testing.allocator.free(normalized);
    try callback(normalized, content, context);
}

fn pathExists(path: []const u8) bool {
    std.Io.Dir.cwd().access(std.testing.io, path, .{}) catch return false;
    return true;
}

fn dirExists(path: []const u8) bool {
    var dir = std.Io.Dir.cwd().openDir(std.testing.io, path, .{}) catch return false;
    dir.close(std.testing.io);
    return true;
}

fn isSourceOrHeader(path: []const u8) bool {
    return std.mem.endsWith(u8, path, ".zig") or std.mem.endsWith(u8, path, ".h");
}

test "source boundary test detector recognizes named and anonymous blocks" {
    try std.testing.expect(try containsTestBlock("test \"named\" {}"));
    try std.testing.expect(try containsTestBlock("test {}"));
    try std.testing.expect(!try containsTestBlock("const test_value = true;"));
}

fn isForbiddenSrcTestFile(path: []const u8) bool {
    const name = std.Io.Dir.path.basename(path);
    return std.mem.eql(u8, name, "test.zig") or
        (std.mem.startsWith(u8, name, "test_") and std.mem.endsWith(u8, name, ".zig")) or
        std.mem.endsWith(u8, name, "_test.zig") or
        std.mem.find(u8, name, "test_root") != null or
        std.mem.eql(u8, name, "testing.zig");
}

fn hasCheckableExtension(path: []const u8) bool {
    return std.mem.endsWith(u8, path, ".zig") or
        std.mem.endsWith(u8, path, ".sh") or
        std.mem.endsWith(u8, path, ".md");
}

fn firstLine(content: []const u8) []const u8 {
    const end = std.mem.findScalar(u8, content, '\n') orelse content.len;
    return std.mem.trimEnd(u8, content[0..end], "\r");
}

fn containsTestBlock(content: []const u8) !bool {
    var parsed = try ZigTokens.init(content);
    defer parsed.deinit();
    for (parsed.tokens.items) |token| if (token.tag == .keyword_test) return true;
    return false;
}

fn containsProductionTestHook(content: []const u8) !bool {
    var parsed = try ZigTokens.init(content);
    defer parsed.deinit();
    const tokens = parsed.tokens.items;
    for (tokens, 0..) |token, i| {
        if (token.tag == .identifier) {
            const name = parsed.text(i);
            if (std.mem.find(u8, name, "ForTest") != null or
                std.mem.find(u8, name, "forTest") != null or
                std.mem.find(u8, name, "onlyForTest") != null or
                std.mem.find(u8, name, "test_mode") != null)
            {
                return true;
            }
            if (std.mem.eql(u8, name, "std") and i + 2 < tokens.len and
                tokens[i + 1].tag == .period and std.mem.eql(u8, parsed.text(i + 2), "testing"))
            {
                return true;
            }
        }
        if (token.tag == .builtin and std.mem.eql(u8, parsed.text(i), "@import") and
            i + 3 < tokens.len and tokens[i + 1].tag == .l_paren and
            tokens[i + 2].tag == .string_literal and std.mem.eql(u8, parsed.text(i + 2), "\"testing.zig\"") and
            tokens[i + 3].tag == .r_paren)
        {
            return true;
        }
        if (token.tag == .keyword_pub and i + 2 < tokens.len and
            tokens[i + 1].tag == .keyword_const and tokens[i + 2].tag == .identifier and
            std.mem.find(u8, parsed.text(i + 2), "testing") != null)
        {
            return true;
        }
    }
    return false;
}

// Tokenize once so literals, comments and whitespace cannot change boundary decisions.
const ZigTokens = struct {
    source: [:0]u8,
    tokens: std.ArrayList(std.zig.Token) = .empty,

    fn init(content: []const u8) !ZigTokens {
        var self: ZigTokens = .{ .source = try std.testing.allocator.dupeSentinel(u8, content, 0) };
        errdefer self.deinit();
        var tokenizer = std.zig.Tokenizer.init(self.source);
        while (true) {
            const token = tokenizer.next();
            if (token.tag == .eof) break;
            try self.tokens.append(std.testing.allocator, token);
        }
        return self;
    }

    fn deinit(self: *ZigTokens) void {
        self.tokens.deinit(std.testing.allocator);
        std.testing.allocator.free(self.source);
    }

    fn text(self: ZigTokens, index: usize) []const u8 {
        const token = self.tokens.items[index];
        return self.source[token.loc.start..token.loc.end];
    }

    fn stdRootEnd(self: ZigTokens, index: usize, aliases: *const std.StringHashMap(void)) ?usize {
        if (self.tokens.items[index].tag == .identifier and aliases.contains(self.text(index))) return index + 1;
        if (index + 3 < self.tokens.items.len and self.tokens.items[index].tag == .builtin and
            std.mem.eql(u8, self.text(index), "@import") and self.tokens.items[index + 1].tag == .l_paren and
            std.mem.eql(u8, self.text(index + 2), "\"std\"") and self.tokens.items[index + 3].tag == .r_paren)
            return index + 4;
        return null;
    }
};

fn isPlatformNamespace(name: []const u8) bool {
    return std.mem.eql(u8, name, "posix") or std.mem.eql(u8, name, "os") or std.mem.eql(u8, name, "c") or
        std.mem.eql(u8, name, "@\"posix\"") or std.mem.eql(u8, name, "@\"os\"") or std.mem.eql(u8, name, "@\"c\"") or
        std.mem.eql(u8, name, "\"posix\"") or std.mem.eql(u8, name, "\"os\"") or std.mem.eql(u8, name, "\"c\"");
}

fn containsStdPlatformApi(content: []const u8) !bool {
    var parsed = try ZigTokens.init(content);
    defer parsed.deinit();
    var aliases = std.StringHashMap(void).init(std.testing.allocator);
    defer aliases.deinit();
    try aliases.put("std", {});
    const tokens = parsed.tokens.items;
    // Zig declarations may refer to declarations later in the same container.
    var changed = true;
    while (changed) {
        changed = false;
        for (tokens, 0..) |token, index| {
            if (token.tag != .keyword_const or index + 3 >= tokens.len or
                tokens[index + 1].tag != .identifier or tokens[index + 2].tag != .equal) continue;
            const end = parsed.stdRootEnd(index + 3, &aliases) orelse continue;
            if (end >= tokens.len or tokens[end].tag != .semicolon) continue;
            const result = try aliases.getOrPut(parsed.text(index + 1));
            if (!result.found_existing) changed = true;
        }
    }
    for (tokens, 0..) |token, index| {
        if (parsed.stdRootEnd(index, &aliases)) |end| {
            if (end + 1 < tokens.len and tokens[end].tag == .period and isPlatformNamespace(parsed.text(end + 1))) return true;
        }
        if (token.tag == .builtin and std.mem.eql(u8, parsed.text(index), "@field") and
            index + 2 < tokens.len and tokens[index + 1].tag == .l_paren)
        {
            const end = parsed.stdRootEnd(index + 2, &aliases) orelse continue;
            if (end + 2 < tokens.len and tokens[end].tag == .comma and
                tokens[end + 1].tag == .string_literal and isPlatformNamespace(parsed.text(end + 1)) and
                tokens[end + 2].tag == .r_paren) return true;
        }
    }
    return false;
}

const ImportIterator = struct {
    parsed: ZigTokens,
    index: usize = 0,

    fn init(content: []const u8) !ImportIterator {
        return .{ .parsed = try ZigTokens.init(content) };
    }

    fn deinit(self: *ImportIterator) void {
        self.parsed.deinit();
    }

    fn next(self: *ImportIterator) ?[]const u8 {
        const tokens = self.parsed.tokens.items;
        while (self.index + 3 < tokens.len) {
            const index = self.index;
            self.index += 1;
            if (tokens[index].tag != .builtin or !std.mem.eql(u8, self.parsed.text(index), "@import") or
                tokens[index + 1].tag != .l_paren or tokens[index + 2].tag != .string_literal or
                tokens[index + 3].tag != .r_paren) continue;
            const literal = self.parsed.text(index + 2);
            return literal[1 .. literal.len - 1];
        }
        return null;
    }
};

test "platform API boundary recognizes imports aliases and token spacing without fixture false positives" {
    for ([_][]const u8{
        "const descriptor = std . posix . socket;",
        "const native = @import(\"std\") . os;",
        "const standard = @import(\"std\"); const native = standard.c;",
        "const x = y; const y = @import(\"std\"); const native = x.posix;",
        "const native = @field(@import(\"std\"), \"os\");",
        "const native = std.@\"posix\";",
    }) |source| try std.testing.expect(try containsStdPlatformApi(source));
    for ([_][]const u8{
        "// std.posix.socket\nconst text = \"std.os.windows\";",
        "const name = mystd.posix; const value = std.crypto;",
        "const fixture = \\\\std.c;",
    }) |source| try std.testing.expect(!try containsStdPlatformApi(source));
}

test "import and test block boundaries ignore literal fixtures and comments" {
    try std.testing.expect(!try containsTestBlock("// test \"comment\" {}\nconst fixture = \"test {}\";"));
    try std.testing.expect(try containsTestBlock("test\n\"split\" {}"));
    var imports = try ImportIterator.init("// @import(\"../src/fake.zig\")\nconst fixture = \"@import(\\\"../src/fake.zig\\\")\"; const real = @import ( \"../src/real.zig\" );");
    defer imports.deinit();
    try std.testing.expectEqualStrings("../src/real.zig", imports.next().?);
    try std.testing.expect(imports.next() == null);
}

fn resolveRelativeImport(allocator: std.mem.Allocator, file_path: []const u8, import_path: []const u8) ![]u8 {
    const dir = std.Io.Dir.path.dirname(file_path) orelse ".";
    const joined = try std.Io.Dir.path.join(allocator, &.{ dir, import_path });
    defer allocator.free(joined);
    return normalizePath(allocator, joined);
}

fn normalizePath(allocator: std.mem.Allocator, path: []const u8) ![]u8 {
    var parts: std.ArrayList([]const u8) = .empty;
    defer parts.deinit(allocator);

    var it = std.mem.tokenizeAny(u8, path, "/\\");
    while (it.next()) |part| {
        if (std.mem.eql(u8, part, ".")) continue;
        if (std.mem.eql(u8, part, "..")) {
            if (parts.items.len != 0) _ = parts.pop();
            continue;
        }
        try parts.append(allocator, part);
    }

    return std.mem.join(allocator, "/", parts.items);
}

test "source boundary paths preserve layer and self exclusions across native separators" {
    for ([_][]const u8{ "src/platform/compat/console.zig", "src/platform\\compat\\console.zig", "src\\platform\\compat\\console.zig" }) |path| {
        const normalized = try normalizePath(std.testing.allocator, path);
        defer std.testing.allocator.free(normalized);
        try std.testing.expectEqualStrings("src/platform/compat/console.zig", normalized);
        try std.testing.expect(pathStartsWithSrcDir(normalized, "platform"));
        try std.testing.expect(!pathStartsWithSrcDir(normalized, "platform_extra"));
    }
    const self = try normalizePath(std.testing.allocator, "tests/checks\\test_source_boundaries.zig");
    defer std.testing.allocator.free(self);
    try std.testing.expectEqualStrings("tests/checks/test_source_boundaries.zig", self);
    const resolved = try resolveRelativeImport(std.testing.allocator, "src/platform/compat/console.zig", "../../app/server.zig");
    defer std.testing.allocator.free(resolved);
    try std.testing.expect(pathStartsWithSrcDir(resolved, "app"));
}

fn pathStartsWithSrcDir(path: []const u8, dir: []const u8) bool {
    if (!std.mem.startsWith(u8, path, "src/")) return false;
    const rest = path["src/".len..];
    return std.mem.eql(u8, rest, dir) or
        (std.mem.startsWith(u8, rest, dir) and rest.len > dir.len and rest[dir.len] == '/');
}

fn fail(comptime fmt: []const u8, args: anytype) CheckError {
    std.debug.print(fmt ++ "\n", args);
    return CheckError.CheckFailed;
}
