// src/platform/bindings/pcre2.zig - PCRE2 regular expression C bindings with bounded backtracking.
const std = @import("std");
const c = @import("c_pcre2");

const DEFAULT_MATCH_LIMIT: u32 = 10_000;
const DEFAULT_DEPTH_LIMIT: u32 = 256;

pub const pcre2_code = opaque {};
pub const pcre2_match_data = opaque {};
pub const pcre2_compile_context = opaque {};
pub const pcre2_match_context = opaque {};

extern "c" fn pcre2_compile_8(
    pattern: [*c]const u8,
    length: usize,
    options: u32,
    errorcode: *c_int,
    erroroffset: *usize,
    ccontext: ?*const pcre2_compile_context,
) ?*pcre2_code;

extern "c" fn pcre2_match_8(
    code: *const pcre2_code,
    subject: [*c]const u8,
    length: usize,
    startoffset: usize,
    options: u32,
    match_data: *pcre2_match_data,
    mcontext: ?*const pcre2_match_context,
) c_int;

extern "c" fn pcre2_match_data_create_8(
    oveccount: u32,
    gcontext: ?*anyopaque,
) ?*pcre2_match_data;

extern "c" fn pcre2_match_context_create_8(gcontext: ?*anyopaque) ?*pcre2_match_context;
extern "c" fn pcre2_match_context_free_8(mcontext: *pcre2_match_context) void;
extern "c" fn pcre2_set_match_limit_8(mcontext: *pcre2_match_context, value: u32) c_int;
extern "c" fn pcre2_set_depth_limit_8(mcontext: *pcre2_match_context, value: u32) c_int;

pub extern "c" fn pcre2_code_free_8(code: *pcre2_code) void;
extern "c" fn pcre2_match_data_free_8(match_data: *pcre2_match_data) void;
extern "c" fn pcre2_pattern_info_8(code: *const pcre2_code, what: u32, where: *anyopaque) c_int;

pub fn compiledCodeSize(code: *const pcre2_code) usize {
    var size: usize = undefined;
    const result = pcre2_pattern_info_8(code, c.PCRE2_INFO_SIZE, &size);
    std.debug.assert(result == 0);
    return size;
}

pub const CompileDiagnostic = struct {
    code: c_int = 0,
    offset: usize = 0,
};

/// Returns owned code, released with pcre2_code_free_8. Diagnostic describes compile failure.
pub fn compileCode(pattern: []const u8, diagnostic: *CompileDiagnostic) !*pcre2_code {
    return compileCodeWithOptions(pattern, 0, diagnostic);
}

/// Compiles a case-insensitive regex suitable for DNS domain matching.
pub fn compileDomainCode(pattern: []const u8, diagnostic: *CompileDiagnostic) !*pcre2_code {
    return compileCodeWithOptions(pattern, c.PCRE2_CASELESS, diagnostic);
}

fn compileCodeWithOptions(pattern: []const u8, options: u32, diagnostic: *CompileDiagnostic) !*pcre2_code {
    diagnostic.* = .{};
    return pcre2_compile_8(pattern.ptr, pattern.len, options, &diagnostic.code, &diagnostic.offset, null) orelse
        if (diagnostic.code == c.PCRE2_ERROR_HEAP_FAILED) error.OutOfMemory else error.InvalidRegex;
}

/// Reusable bounded match scratch avoiding per-match C heap allocations.
pub const MatchScratch = struct {
    match_data: *pcre2_match_data,
    match_ctx: *pcre2_match_context,

    pub fn init() !MatchScratch {
        const match_data = pcre2_match_data_create_8(1, null) orelse return error.OutOfMemory;
        errdefer pcre2_match_data_free_8(match_data);
        const match_ctx = pcre2_match_context_create_8(null) orelse return error.OutOfMemory;
        errdefer pcre2_match_context_free_8(match_ctx);
        _ = pcre2_set_match_limit_8(match_ctx, DEFAULT_MATCH_LIMIT);
        _ = pcre2_set_depth_limit_8(match_ctx, DEFAULT_DEPTH_LIMIT);
        return .{ .match_data = match_data, .match_ctx = match_ctx };
    }

    pub fn deinit(self: *MatchScratch) void {
        pcre2_match_context_free_8(self.match_ctx);
        pcre2_match_data_free_8(self.match_data);
    }

    pub fn match(self: *const MatchScratch, code: *const pcre2_code, subject: []const u8) !bool {
        // PCRE2 tracks captures in internal frame storage; oveccount=1 returns >= 0 on any match.
        const result = pcre2_match_8(code, subject.ptr, subject.len, 0, 0, self.match_data, self.match_ctx);
        if (result >= 0) return true;
        if (result == c.PCRE2_ERROR_NOMATCH) return false;
        if (result == c.PCRE2_ERROR_NOMEMORY) return error.OutOfMemory;
        return error.RegexMatchFailed;
    }
};
