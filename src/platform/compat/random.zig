// Cross-platform cryptographically secure random bytes and fast thread-local PRNG.
const std = @import("std");
const builtin = @import("builtin");
const ssl = @import("../bindings/boringssl.zig");

threadlocal var fast_prng_state: ?std.Random.DefaultPrng = null;

const windows_crypto = if (builtin.os.tag == .windows)
    struct {
        const NTSTATUS = i32;

        extern "bcrypt" fn BCryptGenRandom(
            hAlgorithm: ?*anyopaque,
            pbBuffer: [*]u8,
            cbBuffer: u32,
            dwFlags: u32,
        ) callconv(.winapi) NTSTATUS;

        const BCRYPT_USE_SYSTEM_PREFERRED_RNG: u32 = 0x00000002;

        fn bytes(buffer: []u8) bool {
            if (buffer.len == 0) return true;
            const rc = BCryptGenRandom(null, buffer.ptr, @intCast(buffer.len), BCRYPT_USE_SYSTEM_PREFERRED_RNG);
            return rc == 0;
        }
    }
else
    struct {
        fn bytes(_: []u8) bool {
            return false;
        }
    };

/// Use the system RNG for security-sensitive bytes.
pub fn bytes(buffer: []u8) void {
    if (buffer.len == 0) return;

    if (ssl.RAND_bytes(buffer.ptr, buffer.len) == 1) return;

    if (builtin.os.tag == .windows) {
        if (windows_crypto.bytes(buffer)) return;
    }

    if (@hasDecl(std.posix.system, "arc4random_buf") and @TypeOf(std.posix.system.arc4random_buf) != void) {
        std.posix.system.arc4random_buf(buffer.ptr, buffer.len);
        return;
    }

    if (@hasDecl(std.posix.system, "getrandom") and @TypeOf(std.posix.system.getrandom) != void) {
        var i: usize = 0;
        while (i < buffer.len) {
            const chunk = buffer[i..];
            const rc = std.posix.system.getrandom(chunk.ptr, chunk.len, 0);
            switch (std.posix.errno(rc)) {
                .SUCCESS => {
                    const n: usize = @intCast(rc);
                    if (n == 0) break;
                    i += n;
                },
                .INTR => continue,
                else => break,
            }
        }
        if (i == buffer.len) return;
    }

    if (@hasDecl(std.posix.system, "getentropy") and @TypeOf(std.posix.system.getentropy) != void) {
        var i: usize = 0;
        while (i < buffer.len) {
            const n = @min(buffer.len - i, 256);
            const rc = std.posix.system.getentropy(buffer[i .. i + n].ptr, n);
            if (std.posix.errno(rc) == .SUCCESS) {
                i += n;
                continue;
            }
            break;
        }
        if (i == buffer.len) return;
    }

    @panic("platform.compat.random: secure entropy source unavailable");
}

pub fn fastSeed() u64 {
    return fastRandom().int(u64);
}

/// Uniform integer below the exclusive upper bound.
pub fn uintLessThan(comptime T: type, upper: T) T {
    if (upper <= 1) return 0;
    return fastRandom().uintLessThan(T, upper);
}

fn fastRandom() std.Random {
    return ensureFastPrng().random();
}

fn ensureFastPrng() *std.Random.DefaultPrng {
    if (fast_prng_state) |*prng| return prng;

    var seed: u64 = 0;
    bytes(std.mem.asBytes(&seed));
    fast_prng_state = std.Random.DefaultPrng.init(seed);
    return &(fast_prng_state.?);
}
