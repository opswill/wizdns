// observability/logger_timing.zig - request id timing helpers for logger

const std = @import("std");
const REQUEST_ID_BYTES: usize = 8;
const SWEEP_INTERVAL: usize = 256;
const ENTRY_TTL_NS: u64 = 60 * std.time.ns_per_s;
const MAX_ENTRIES: usize = 4096;
const SWEEP_BATCH_CAPACITY: usize = 256;

pub fn elapsedSinceNs(now_ns: u64, base_ns: u64) u64 {
    if (now_ns <= base_ns) return 0;
    return now_ns - base_ns;
}

pub const RequestTimingTracker = struct {
    entries: std.AutoHashMapUnmanaged([REQUEST_ID_BYTES]u8, Entry) = .{},
    ops: usize = 0,

    const Entry = struct {
        start_ns: u64,
        last_seen_ns: u64,
    };

    pub fn deinit(self: *RequestTimingTracker, allocator: std.mem.Allocator) void {
        self.entries.deinit(allocator);
    }

    pub fn getOrInitElapsedNs(
        self: *RequestTimingTracker,
        allocator: std.mem.Allocator,
        request_id: []const u8,
        now_ns: u64,
    ) ?u64 {
        if (request_id.len < REQUEST_ID_BYTES) return null;

        // Synchronous startup and shutdown never overlap the writer thread.
        self.ops += 1;

        if (self.entries.count() > MAX_ENTRIES) {
            // Bound memory at the cost of restarting elapsed times.
            self.entries.clearRetainingCapacity();
        } else if ((self.ops % SWEEP_INTERVAL) == 0 and self.entries.count() > 0) {
            var expired_keys: [SWEEP_BATCH_CAPACITY][REQUEST_ID_BYTES]u8 = undefined;
            var expired_len: usize = 0;
            var it = self.entries.iterator();
            while (it.next()) |entry| {
                if (elapsedSinceNs(now_ns, entry.value_ptr.last_seen_ns) > ENTRY_TTL_NS) {
                    expired_keys[expired_len] = entry.key_ptr.*;
                    expired_len += 1;
                    if (expired_len == expired_keys.len) break;
                }
            }
            for (expired_keys[0..expired_len]) |key| {
                _ = self.entries.remove(key);
            }
        }

        var key: [REQUEST_ID_BYTES]u8 = undefined;
        @memcpy(&key, request_id[0..REQUEST_ID_BYTES]);

        if (self.entries.getPtr(key)) |ent| {
            if (elapsedSinceNs(now_ns, ent.last_seen_ns) > ENTRY_TTL_NS) ent.start_ns = now_ns;
            ent.last_seen_ns = now_ns;
            return elapsedSinceNs(now_ns, ent.start_ns);
        }

        self.entries.put(allocator, key, .{ .start_ns = now_ns, .last_seen_ns = now_ns }) catch return null;
        return 0;
    }
};

pub fn formatElapsedInto(buf: []u8, elapsed_ns: u64) ![]const u8 {
    // Round to the nearest microsecond for millisecond output.
    var ms: u64 = elapsed_ns / std.time.ns_per_ms;
    const rem_ns: u64 = elapsed_ns % std.time.ns_per_ms;

    var us: u64 = (rem_ns + (std.time.ns_per_us / 2)) / std.time.ns_per_us;
    if (us >= 1000) {
        ms += 1;
        us = 0;
    }

    return std.mem.print(buf, "+{d}.{d:0>3} ms", .{ ms, us });
}
