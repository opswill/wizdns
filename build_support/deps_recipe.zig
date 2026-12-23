// Builds static dependency libraries into a staged install prefix using Zig as the C/C++ toolchain.
const std = @import("std");
const builtin = @import("builtin");
const host = @import("host_io.zig");
const Context = host.Context;

pub fn selectGenerator(ctx: Context) ![]const u8 {
    if (ctx.env.get("CMAKE_GENERATOR")) |gen| {
        if (gen.len != 0) return gen;
    }
    if (try host.findExecutableOnPath(ctx.io, ctx.allocator, ctx.env, "ninja") != null) return "Ninja";
    if (builtin.os.tag != .windows and try host.findExecutableOnPath(ctx.io, ctx.allocator, ctx.env, "make") != null) return "Unix Makefiles";
    return "Ninja";
}

pub fn build(ctx: Context, triple: []const u8, sysroot: []const u8, launcher: []const u8, install_dir: []const u8) !void {
    const jobs_env = ctx.env.get("WIZDNS_DEPS_JOBS") orelse "";
    const jobs = if (jobs_env.len == 0) "2" else jobs_env;
    if ((std.fmt.parseInt(u32, jobs, 10) catch return error.InvalidJobCount) == 0) return error.InvalidJobCount;

    const cwd = std.Io.Dir.cwd();
    const root = try cwd.realPathFileAlloc(ctx.io, ".", ctx.allocator);
    // CMake persists paths as quoted strings where native Windows backslashes act as escapes.
    if (builtin.os.tag == .windows) std.mem.replaceScalar(u8, root, '\\', '/');

    const output = try ctx.print("{s}/deps/build/{s}", .{ root, triple });
    const install_abs = try std.Io.Dir.path.resolveAlloc(ctx.allocator, &.{ root, install_dir });
    if (builtin.os.tag == .windows) std.mem.replaceScalar(u8, install_abs, '\\', '/');

    try cwd.deleteTree(ctx.io, output);
    try cwd.createDirPath(ctx.io, install_abs);

    const tools = try ctx.print("{s}/tools", .{output});
    try cwd.createDirPath(ctx.io, tools);
    for ([_][]const u8{ "zigcc", "zigcxx", "zigar", "zigranlib" }) |name| {
        const destination = try ctx.print("{s}/{s}{s}", .{ tools, name, if (builtin.os.tag == .windows) ".exe" else "" });
        try cwd.copyFile(launcher, cwd, destination, ctx.io, .{});
    }

    try ctx.env.put("ZIG_TARGET", triple);
    try ctx.env.put("ZIG_SYSROOT", if (std.mem.eql(u8, sysroot, "none")) "" else sysroot);
    try ctx.env.put("ZIG_TOOL_DIR", tools);
    try ctx.env.put("ZIG_TOOL_SUFFIX", if (builtin.os.tag == .windows) ".exe" else "");

    const generator = try selectGenerator(ctx);
    const toolchain = try ctx.print("-DCMAKE_TOOLCHAIN_FILE={s}/build_support/toolchains/zig.cmake", .{root});

    for ([_][]const u8{ "pcre2", "boringssl", "nghttp2", "nghttp3", "ngtcp2" }) |name| {
        const dir = try ctx.print("{s}/{s}", .{ output, name });
        var argv: std.ArrayList([]const u8) = .empty;
        try argv.appendSlice(ctx.allocator, &.{
            "cmake",
            "-S",
            try prepareProtocolSource(ctx, output, name, triple),
            "-B",
            dir,
            "-G",
            generator,
            toolchain,
            try ctx.print("-DCMAKE_INSTALL_PREFIX={s}", .{install_abs}),
            "-DCMAKE_BUILD_TYPE=Release",
            "-DBUILD_SHARED_LIBS=OFF",
        });
        if (std.mem.eql(u8, name, "pcre2")) {
            try argv.appendSlice(ctx.allocator, &.{
                "-DBUILD_STATIC_LIBS=ON",
                "-DPCRE2_BUILD_PCRE2_8=ON",
                "-DPCRE2_BUILD_PCRE2_16=OFF",
                "-DPCRE2_BUILD_PCRE2_32=OFF",
                "-DPCRE2_BUILD_PCRE2GREP=OFF",
                "-DPCRE2_BUILD_TESTS=OFF",
            });
        } else if (std.mem.eql(u8, name, "boringssl")) {
            try argv.appendSlice(ctx.allocator, &.{
                "-DCMAKE_POSITION_INDEPENDENT_CODE=ON",
                "-DBUILD_TESTING=OFF",
            });
        } else {
            try argv.appendSlice(ctx.allocator, &.{ "-DENABLE_LIB_ONLY=ON", "-DBUILD_TESTING=OFF" });
            try argv.appendSlice(ctx.allocator, if (std.mem.eql(u8, name, "nghttp2"))
                &.{"-DBUILD_STATIC_LIBS=ON"}
            else
                &.{ "-DENABLE_STATIC_LIB=ON", "-DENABLE_SHARED_LIB=OFF" });
            // Released protocol objects must not retain each connection's historical peak.
            if (std.mem.eql(u8, name, "ngtcp2") or std.mem.eql(u8, name, "nghttp3"))
                try argv.append(ctx.allocator, "-DCMAKE_C_FLAGS_INIT=-DNOMEMPOOL");
            if (std.mem.eql(u8, name, "ngtcp2")) {
                try argv.appendSlice(ctx.allocator, &.{
                    "-DENABLE_OPENSSL=OFF",
                    "-DENABLE_BORINGSSL=ON",
                    try ctx.print("-DBORINGSSL_INCLUDE_DIR:PATH={s}/include", .{install_abs}),
                    try ctx.print("-DBORINGSSL_LIBRARIES:STRING={s}/lib/libssl.a;{s}/lib/libcrypto.a", .{ install_abs, install_abs }),
                });
            }
        }

        try ctx.run(argv.items);

        if (std.mem.eql(u8, name, "boringssl")) {
            try ctx.run(&.{ "cmake", "--build", dir, "--parallel", jobs, "--target", "ssl", "crypto" });
            try cwd.createDirPath(ctx.io, try ctx.print("{s}/lib", .{install_abs}));
            for ([_][]const u8{ "ssl", "crypto" }) |lib| {
                try cwd.copyFile(
                    try ctx.print("{s}/lib{s}.a", .{ dir, lib }),
                    cwd,
                    try ctx.print("{s}/lib/lib{s}.a", .{ install_abs, lib }),
                    ctx.io,
                    .{},
                );
            }
            try ctx.copyTree("deps/src/boringssl/include", try ctx.print("{s}/include", .{install_abs}));
        } else {
            try ctx.run(&.{ "cmake", "--build", dir, "--parallel", jobs });
            try ctx.run(&.{ "cmake", "--install", dir });
        }
    }
}

fn prepareProtocolSource(ctx: Context, output: []const u8, name: []const u8, triple: []const u8) ![]const u8 {
    const source = try ctx.print("deps/src/{s}", .{name});
    if (std.mem.eql(u8, name, "boringssl") and std.mem.indexOf(u8, triple, "-windows-") != null) {
        return prepareWindowsBoringSslSource(ctx, output, source);
    }
    if (!std.mem.eql(u8, name, "ngtcp2") and !std.mem.eql(u8, name, "nghttp3") and !std.mem.eql(u8, name, "nghttp2")) return source;

    // Keep locked sources untouched; prepare private storage in the build copy.
    const prepared = try ctx.print("{s}/source/{s}", .{ output, name });
    try ctx.copyTree(source, prepared);
    const header_path = try ctx.print("{s}/lib/{s}_map.h", .{ prepared, name });
    const header = try ctx.read(header_path);
    const begin = std.mem.indexOf(u8, header, try ctx.print("typedef struct {s}_map {{", .{name})) orelse return error.InvalidProtocolMap;
    const end_marker = try ctx.print("}} {s}_map;", .{name});
    const end = (std.mem.indexOfPos(u8, header, begin, end_marker) orelse return error.InvalidProtocolMap) + end_marker.len;
    const is_h2 = std.mem.eql(u8, name, "nghttp2");
    const updated = if (is_h2) try ctx.print(
        "{s}typedef struct nghttp2_map {{\n  struct nghttp2_map_node *root;\n  nghttp2_mem *mem;\n  size_t size;\n}} nghttp2_map;{s}",
        .{ header[0..begin], header[end..] },
    ) else try ctx.print(
        "{s}#include \"{s}_ksl.h\"\ntypedef struct {s}_map {{\n  {s}_ksl tree;\n}} {s}_map;{s}",
        .{ header[0..begin], name, name, name, name, header[end..] },
    );
    const debug_declaration = try ctx.print("#ifndef WIN32\nvoid {s}_map_print_distance(const {s}_map *map);\n#endif /* !defined(WIN32) */\n", .{ name, name });
    try ctx.write(header_path, try std.mem.replaceOwned(u8, ctx.allocator, updated, debug_declaration, ""));
    const prologue = if (is_h2) try ctx.print(
        "#include \"nghttp2_map.h\"\n#define MAP nghttp2_map\n#define MAP_KEY nghttp2_map_key_type\n#define MAP_NODE nghttp2_map_node\n#define MAP_MEM nghttp2_mem\n#define MEM_MALLOC nghttp2_mem_malloc\n#define MEM_FREE nghttp2_mem_free\n#define ERR_NOMEM NGHTTP2_ERR_NOMEM\n#define ERR_INVALID NGHTTP2_ERR_INVALID_ARGUMENT\n#define QUAL\n",
        .{},
    ) else try ctx.print(
        "#include \"{s}_map.h\"\n#define MAP {s}_map\n#define MAP_KEY {s}_map_key_type\n#define LIB_PREFIX {s}_\n",
        .{ name, name, name, name },
    );
    const implementation = if (is_h2) "build_support/protocol_tree_map.c" else "build_support/protocol_map.c";
    try ctx.write(try ctx.print("{s}/lib/{s}_map.c", .{ prepared, name }), try ctx.print("{s}{s}", .{ prologue, try ctx.read(implementation) }));
    try preparePriorityQueue(ctx, prepared, name);
    if (std.mem.eql(u8, name, "nghttp3")) {
        try prepareHttp3Priority(ctx, prepared);
        try prepareHttp3Chunk(ctx, prepared);
    }
    return prepared;
}

fn preparePriorityQueue(ctx: Context, source: []const u8, name: []const u8) !void {
    const path = try ctx.print("{s}/lib/{s}_pq.h", .{ source, name });
    const header = try ctx.read(path);
    const begin = std.mem.indexOf(u8, header, "/* Implementation of priority queue */") orelse return error.InvalidProtocolQueue;
    const end = std.mem.lastIndexOf(u8, header, "#endif") orelse return error.InvalidProtocolQueue;
    const is_h2 = std.mem.eql(u8, name, "nghttp2");
    const has_clear = is_h2 or std.mem.eql(u8, name, "nghttp3");
    const qual = if (is_h2) "" else "const";
    const less = try ctx.print("{s}_pq_less", .{name});
    const template =
        \\/* Stable entries own their positions; clear/free never walk the entries. */
        \\#define @UPPER@_PQ_BAD_INDEX SIZE_MAX
        \\typedef struct @P@_pq_entry {
        \\  size_t index;
        \\  struct @P@_pq_entry *parent, *left, *right;
        \\} @P@_pq_entry;
        \\typedef int (*@LESS@)(const @P@_pq_entry *, const @P@_pq_entry *);
        \\typedef struct @P@_pq {
        \\  @P@_pq_entry *root;
        \\  size_t length;
        \\  @LESS@ less;
        \\} @P@_pq;
        \\void @P@_pq_init(@P@_pq *, @LESS@, @QUAL@ @P@_mem *);
        \\void @P@_pq_free(@P@_pq *);
        \\int @P@_pq_push(@P@_pq *, @P@_pq_entry *);
        \\void @P@_pq_sift_up(@P@_pq *, @P@_pq_entry *);
        \\void @P@_pq_sift_down(@P@_pq *, @P@_pq_entry *);
        \\@P@_pq_entry *@P@_pq_top(const @P@_pq *);
        \\void @P@_pq_pop(@P@_pq *);
        \\void @P@_pq_remove(@P@_pq *, @P@_pq_entry *);
        \\int @P@_pq_empty(const @P@_pq *);
        \\size_t @P@_pq_size(const @P@_pq *);
        \\@CLEAR@
        \\
    ;
    var body = try std.mem.replaceOwned(u8, ctx.allocator, template, "@UPPER@", try std.ascii.allocUpperString(ctx.allocator, name));
    body = try std.mem.replaceOwned(u8, ctx.allocator, body, "@CLEAR@", if (has_clear) "void @P@_pq_clear(@P@_pq *);" else "");
    body = try std.mem.replaceOwned(u8, ctx.allocator, body, "@LESS@", less);
    body = try std.mem.replaceOwned(u8, ctx.allocator, body, "@QUAL@", qual);
    body = try std.mem.replaceOwned(u8, ctx.allocator, body, "@P@", name);
    try ctx.write(path, try ctx.print("{s}{s}{s}", .{ header[0..begin], body, header[end..] }));
    const prologue = try ctx.print(
        "#include \"{s}_pq.h\"\n#define PQ {s}_pq\n#define ENTRY {s}_pq_entry\n#define MEM {s}_mem\n#define LESS {s}\n#define QUAL {s}\n#define HAS_CLEAR {d}\n",
        .{ name, name, name, name, less, qual, @intFromBool(has_clear) },
    );
    try ctx.write(try ctx.print("{s}/lib/{s}_pq.c", .{ source, name }), try ctx.print("{s}{s}", .{ prologue, try ctx.read("build_support/protocol_priority_queue.c") }));
}

fn prepareHttp3Priority(ctx: Context, source: []const u8) !void {
    const path = try ctx.print("{s}/lib/nghttp3_conn.c", .{source});
    const original = try ctx.read(path);
    const begin = std.mem.indexOf(u8, original, "conn_on_priority_update_stream(") orelse return error.InvalidProtocolPriority;
    const end = std.mem.indexOfPos(u8, original, begin, "int nghttp3_conn_on_priority_update(") orelse return error.InvalidProtocolPriority;
    const function = original[begin..end];
    const unknown = std.mem.indexOf(u8, function, "  if (stream == NULL) {") orelse return error.InvalidProtocolPriority;
    const existing = std.mem.indexOfPos(u8, function, unknown, "  if (stream->flags & NGHTTP3_STREAM_FLAG_SERVER_PRIORITY_SET)") orelse return error.InvalidProtocolPriority;
    const prefix = try std.mem.replaceOwned(u8, ctx.allocator, function[0..unknown], "  int rv;\n", "");
    // Priority hints must not create request objects before the transport admits a stream.
    try ctx.write(path, try ctx.print("{s}{s}  if (stream == NULL) return 0;\n\n{s}{s}", .{
        original[0..begin], prefix, function[existing..], original[end..],
    }));
}

fn prepareHttp3Chunk(ctx: Context, source: []const u8) !void {
    const path = try ctx.print("{s}/lib/nghttp3_stream.c", .{source});
    const original = try ctx.read(path);
    const begin = std.mem.indexOf(u8, original, "int nghttp3_stream_ensure_chunk(") orelse return error.InvalidProtocolChunk;
    const end = std.mem.indexOfPos(u8, original, begin, "nghttp3_buf *nghttp3_stream_get_chunk(") orelse return error.InvalidProtocolChunk;
    const function = original[begin..end];
    const allocate = std.mem.indexOf(u8, function, "  if (n == NGHTTP3_STREAM_MIN_CHUNK_SIZE) {") orelse return error.InvalidProtocolChunk;
    const reserve = std.mem.indexOf(u8, function, "  if (nghttp3_ringbuf_full(chunks)) {") orelse return error.InvalidProtocolChunk;
    const publish = std.mem.indexOf(u8, function, "  chunk = nghttp3_ringbuf_push_back(chunks);") orelse return error.InvalidProtocolChunk;
    // Upstream nghttp3 >= 1.20 already reserves ownership metadata before chunk allocation.
    if (reserve < allocate and allocate < publish) return;
    if (!(allocate < reserve and reserve < publish)) return error.InvalidProtocolChunk;
    // Reserve ownership metadata before allocating the chunk it must release.
    try ctx.write(path, try ctx.print("{s}{s}{s}{s}{s}{s}", .{
        original[0..begin],          function[0..allocate], function[reserve..publish],
        function[allocate..reserve], function[publish..],   original[end..],
    }));
}

fn prepareWindowsBoringSslSource(ctx: Context, output: []const u8, source: []const u8) ![]const u8 {
    // MinGW winpthreads has a racy static pthread_rwlock_t initializer (rwl_ref returns EBUSY
    // without clearing r when two threads race first lock). Use native Windows SRWLOCK threads.
    const prepared = try ctx.print("{s}/source/boringssl", .{output});
    try ctx.copyTree(source, prepared);

    const internal_path = try ctx.print("{s}/crypto/internal.h", .{prepared});
    const internal_h = try ctx.read(internal_path);
    const old_guard =
        \\#if defined(OPENSSL_THREADS) && \
        \\    (!defined(OPENSSL_WINDOWS) || defined(__MINGW32__))
    ;
    if (std.mem.indexOf(u8, internal_h, old_guard) == null) return error.InvalidBoringSslThreadConfig;
    const new_guard = "#if defined(OPENSSL_THREADS) && !defined(OPENSSL_WINDOWS)";
    try ctx.write(internal_path, try std.mem.replaceOwned(u8, ctx.allocator, internal_h, old_guard, new_guard));

    const thread_win_path = try ctx.print("{s}/crypto/thread_win.cc", .{prepared});
    const thread_win = try ctx.read(thread_win_path);
    const tls_begin_marker = "#define STRINGIFY(x) #x\n";
    const tls_end_marker = "#endif  // _WIN64\n";
    const tls_begin = std.mem.indexOf(u8, thread_win, tls_begin_marker) orelse return error.InvalidBoringSslThreadConfig;
    const tls_end = (std.mem.indexOfPos(u8, thread_win, tls_begin, tls_end_marker) orelse return error.InvalidBoringSslThreadConfig) + tls_end_marker.len;
    const mingw_tls_block =
        \\#if defined(__MINGW32__)
        \\extern "C" {
        \\  extern const PIMAGE_TLS_CALLBACK p_thread_callback_boringssl;
        \\}
        \\__attribute__((section(".CRT$XLC"), used))
        \\const PIMAGE_TLS_CALLBACK p_thread_callback_boringssl = thread_local_destructor;
        \\#else
        \\
    ;
    try ctx.write(thread_win_path, try ctx.print("{s}{s}{s}#endif  // __MINGW32__\n{s}", .{
        thread_win[0..tls_begin],
        mingw_tls_block,
        thread_win[tls_begin..tls_end],
        thread_win[tls_end..],
    }));

    return prepared;
}
