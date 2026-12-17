// src/cache/shard_limits.zig - cache shard capacity distribution helpers

const std = @import("std");

const ESTIMATED_ENTRY_BYTES: u64 = 512;

pub fn shardCount(max_entries: usize, max_bytes: ?u64, max_entry_bytes: usize, max_shards: usize) usize {
    var count = @min(max_entries, max_shards);
    if (max_bytes) |byte_limit| {
        const by_bytes: usize = @intCast(@min(@as(u64, count), byte_limit / ESTIMATED_ENTRY_BYTES));
        count = @min(count, @max(1, by_bytes));
        while (count > 1 and max_entry_bytes > bytesForShard(max_bytes, count, count - 1)) count -= 1;
    }
    return count;
}

pub fn entriesForShard(max_entries: usize, shard_count: usize, shard_index: usize) usize {
    if (shard_index >= shard_count) return 0;
    const base = max_entries / shard_count;
    return base + @intFromBool(shard_index < max_entries % shard_count);
}

pub fn bytesForShard(max_bytes: ?u64, shard_count: usize, shard_index: usize) usize {
    if (shard_index >= shard_count) return 0;
    const byte_limit = max_bytes orelse return std.math.maxInt(usize);
    const shard_bytes = byte_limit / shard_count + @as(u64, @intFromBool(shard_index < byte_limit % shard_count));
    return @intCast(@min(shard_bytes, @as(u64, std.math.maxInt(usize))));
}
