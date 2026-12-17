// Verify shared PCRE2 compilation diagnostics, ownership, and match error semantics.
const std = @import("std");
const regex = @import("wizdns").platform.bindings.regex;

test "PCRE2 compile diagnostics distinguish invalid patterns from matching" {
    var diagnostic: regex.CompileDiagnostic = .{};
    try std.testing.expectError(error.InvalidRegex, regex.compileCode("(", &diagnostic));
    try std.testing.expect(diagnostic.code != 0);
    try std.testing.expectEqual(@as(usize, 1), diagnostic.offset);
    const code = try regex.compileCode("^example\\.com$", &diagnostic);
    defer regex.pcre2_code_free_8(code);
    var scratch = try regex.MatchScratch.init();
    defer scratch.deinit();
    try std.testing.expect(try scratch.match(code, "example.com"));
    try std.testing.expect(!try scratch.match(code, "other.example.com"));
}

test "PCRE2 match limits remain errors rather than nonmatches" {
    var diagnostic: regex.CompileDiagnostic = .{};
    const code = try regex.compileCode("(*LIMIT_MATCH=1)(*NO_START_OPT)(a+)+$", &diagnostic);
    defer regex.pcre2_code_free_8(code);
    var scratch = try regex.MatchScratch.init();
    defer scratch.deinit();
    try std.testing.expectError(error.RegexMatchFailed, scratch.match(code, "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa!"));
}

test "PCRE2 empty pattern and subject retain zero length semantics" {
    var diagnostic: regex.CompileDiagnostic = .{};
    const code = try regex.compileCode("", &diagnostic);
    defer regex.pcre2_code_free_8(code);
    var scratch = try regex.MatchScratch.init();
    defer scratch.deinit();
    try std.testing.expect(try scratch.match(code, ""));
}

test "PCRE2 compiled storage size excludes match scratch" {
    const pattern = "^(a|b){12}$";
    var diagnostic: regex.CompileDiagnostic = .{};
    const code = try regex.compileCode(pattern, &diagnostic);
    defer regex.pcre2_code_free_8(code);
    const size = regex.compiledCodeSize(code);
    try std.testing.expect(size > pattern.len);
    var scratch = try regex.MatchScratch.init();
    defer scratch.deinit();
    try std.testing.expect(try scratch.match(code, "abababababab"));
    try std.testing.expectEqual(size, regex.compiledCodeSize(code));
}
