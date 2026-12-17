// Defines dependency identities and validates locked source manifests.
const std = @import("std");
pub const DependencySpec = struct {
    name: []const u8,
    repo_url: []const u8,
    tag_pattern: []const u8,
    needs_submodules: bool,
    verify_files: []const []const u8,
};

const boringssl_verify = [_][]const u8{
    "include/openssl/ssl.h",
    "include/openssl/crypto.h",
    "lib/libssl.a",
    "lib/libcrypto.a",
};
const nghttp2_verify = [_][]const u8{
    "lib/libnghttp2.a",
    "include/nghttp2/nghttp2.h",
};
const ngtcp2_verify = [_][]const u8{
    "lib/libngtcp2.a",
    "lib/libngtcp2_crypto_boringssl.a",
    "include/ngtcp2/ngtcp2.h",
};
const nghttp3_verify = [_][]const u8{
    "lib/libnghttp3.a",
    "include/nghttp3/nghttp3.h",
};
const pcre2_verify = [_][]const u8{
    "lib/libpcre2-8.a",
    "include/pcre2.h",
};

pub const dependency_specs = [_]DependencySpec{
    .{
        .name = "pcre2",
        .repo_url = "https://github.com/PCRE2Project/pcre2.git",
        .tag_pattern = "pcre2-*",
        .needs_submodules = false,
        .verify_files = &pcre2_verify,
    },
    .{
        .name = "boringssl",
        .repo_url = "https://boringssl.googlesource.com/boringssl",
        .tag_pattern = "0.*",
        .needs_submodules = false,
        .verify_files = &boringssl_verify,
    },
    .{
        .name = "nghttp2",
        .repo_url = "https://github.com/nghttp2/nghttp2.git",
        .tag_pattern = "v*",
        .needs_submodules = true,
        .verify_files = &nghttp2_verify,
    },
    .{
        .name = "ngtcp2",
        .repo_url = "https://github.com/ngtcp2/ngtcp2.git",
        .tag_pattern = "v*",
        .needs_submodules = true,
        .verify_files = &ngtcp2_verify,
    },
    .{
        .name = "nghttp3",
        .repo_url = "https://github.com/ngtcp2/nghttp3.git",
        .tag_pattern = "v*",
        .needs_submodules = true,
        .verify_files = &nghttp3_verify,
    },
};

pub const Entry = struct { commit: []const u8, version: ?[]const u8 };
pub const Manifest = [dependency_specs.len]Entry;

pub fn parse(data: []const u8) !Manifest {
    var result: Manifest = undefined;
    var seen: [dependency_specs.len]bool = @splat(false);
    var lines = std.mem.tokenizeScalar(u8, data, '\n');
    while (lines.next()) |line| {
        var fields = std.mem.tokenizeAny(u8, line, " \t\r");
        const name = fields.next() orelse continue;
        const index = for (dependency_specs, 0..) |spec, i| {
            if (std.mem.eql(u8, spec.name, name)) break i;
        } else return error.UnknownDependency;
        if (seen[index]) return error.DuplicateDependency;
        const commit = fields.next() orelse return error.MissingCommit;
        if (commit.len != 40) return error.InvalidCommit;
        for (commit) |c| if (!std.ascii.isDigit(c) and (c < 'a' or c > 'f')) return error.InvalidCommit;
        result[index] = .{ .commit = commit, .version = fields.next() };
        if (fields.next() != null) return error.InvalidManifest;
        seen[index] = true;
    }
    for (seen) |present| if (!present) return error.MissingDependency;
    return result;
}

pub fn render(a: std.mem.Allocator, manifest: Manifest, versions: bool) ![]const u8 {
    var out: std.Io.Writer.Allocating = .init(a);
    for (dependency_specs, manifest) |spec, entry| {
        try out.writer.print("{s} {s}", .{ spec.name, entry.commit });
        if (versions) if (entry.version) |version| try out.writer.print(" {s}", .{version});
        try out.writer.writeByte('\n');
    }
    return out.toOwnedSlice();
}

pub fn select(spec: DependencySpec, refs: []const u8) !Entry {
    var lines = std.mem.tokenizeScalar(u8, refs, '\n');
    while (lines.next()) |line| {
        var fields = std.mem.tokenizeAny(u8, line, " \t\r");
        const direct = fields.next() orelse continue;
        const ref = fields.next() orelse continue;
        if (!std.mem.startsWith(u8, ref, "refs/tags/") or std.mem.endsWith(u8, ref, "^{}")) continue;
        const tag = ref[10..];
        const prefix = spec.tag_pattern[0 .. spec.tag_pattern.len - 1];
        if (!std.mem.startsWith(u8, tag, prefix)) continue;
        var parts = std.mem.tokenizeAny(u8, tag, "-_.");
        const preview = while (parts.next()) |part| {
            if (std.mem.startsWith(u8, part, "RC") or std.mem.startsWith(u8, part, "rc") or std.mem.startsWith(u8, part, "alpha") or std.mem.startsWith(u8, part, "beta") or std.mem.startsWith(u8, part, "pre")) break true;
        } else false;
        if (preview) continue;
        var all = std.mem.tokenizeScalar(u8, refs, '\n');
        while (all.next()) |candidate| {
            var peeled_fields = std.mem.tokenizeAny(u8, candidate, " \t\r");
            const commit = peeled_fields.next() orelse continue;
            const peeled_ref = peeled_fields.next() orelse continue;
            if (peeled_ref.len == ref.len + 3 and std.mem.startsWith(u8, peeled_ref, ref) and std.mem.endsWith(u8, peeled_ref, "^{}")) return .{ .commit = commit, .version = tag };
        }
        return .{ .commit = direct, .version = tag };
    }
    return error.NoStableTag;
}
