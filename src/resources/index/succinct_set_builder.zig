// Builds LOUDS succinct sets for domain and AdGuard matchers.
const std = @import("std");
const srs_matcher = @import("../query/matcher.zig");

pub const Keys = struct {
    allocator: std.mem.Allocator,
    list: std.ArrayList([]u8) = .empty,

    pub fn deinit(self: *Keys) void {
        for (self.list.items) |key| self.allocator.free(key);
        self.list.deinit(self.allocator);
    }

    pub fn appendReversed(self: *Keys, raw: []const u8) !void {
        const key = try self.allocator.alloc(u8, raw.len);
        errdefer self.allocator.free(key);
        for (raw, 0..) |ch, i| key[raw.len - 1 - i] = ch;
        try self.list.append(self.allocator, key);
    }

    pub fn build(self: *Keys, output_allocator: std.mem.Allocator) !srs_matcher.SuccinctSet {
        const keys = self.list.items;
        std.sort.pdq([]u8, keys, {}, struct {
            fn lessThan(_: void, a: []u8, b: []u8) bool {
                return std.mem.order(u8, a, b) == .lt;
            }
        }.lessThan);

        var unique: usize = 0;
        for (keys) |key| {
            if (unique > 0 and std.mem.eql(u8, key, keys[unique - 1])) {
                self.allocator.free(key);
                continue;
            }
            keys[unique] = key;
            unique += 1;
        }
        self.list.items.len = unique;
        return buildFromSortedKeys(self.allocator, output_allocator, self.list.items);
    }
};

const QueueEntry = struct {
    s: usize,
    e: usize,
    col: usize,
};

fn setBit(list: *std.ArrayList(u64), index: usize, value: bool, allocator: std.mem.Allocator) !void {
    while ((index >> 6) >= list.items.len) {
        try list.append(allocator, 0);
    }
    if (value) {
        list.items[index >> 6] |= (@as(u64, 1) << @intCast(index & 63));
    }
}

fn buildFromSortedKeys(
    temp_allocator: std.mem.Allocator,
    output_allocator: std.mem.Allocator,
    keys: []const []const u8,
) !srs_matcher.SuccinctSet {
    if (keys.len == 0) return error.EmptyKeySet;

    var leaves = std.ArrayList(u64).empty;
    errdefer leaves.deinit(output_allocator);
    var label_bitmap = std.ArrayList(u64).empty;
    errdefer label_bitmap.deinit(output_allocator);
    var labels = std.ArrayList(u8).empty;
    errdefer labels.deinit(output_allocator);

    var queue = std.ArrayList(QueueEntry).empty;
    defer queue.deinit(temp_allocator);
    try queue.append(temp_allocator, .{ .s = 0, .e = keys.len, .col = 0 });

    var label_idx: usize = 0;
    var i: usize = 0;
    while (i < queue.items.len) : (i += 1) {
        const entry = queue.items[i];
        var s = entry.s;
        const e = entry.e;

        if (s >= e) continue;

        if (entry.col == keys[s].len) {
            s += 1;
            try setBit(&leaves, i, true, output_allocator);
        }

        var j = s;
        while (j < e) {
            const frm = j;
            const key = keys[frm];
            if (entry.col >= key.len) {
                j += 1;
                continue;
            }
            while (j < e and keys[j].len > entry.col and keys[j][entry.col] == key[entry.col]) : (j += 1) {}

            try queue.append(temp_allocator, .{ .s = frm, .e = j, .col = entry.col + 1 });
            try labels.append(output_allocator, key[entry.col]);
            try setBit(&label_bitmap, label_idx, false, output_allocator);
            label_idx += 1;
        }

        try setBit(&label_bitmap, label_idx, true, output_allocator);
        label_idx += 1;
    }

    // Ensure leaves bitmap has exact word count for all nodes (even if no leaf bit was set in final word).
    const leaf_words = @divCeil(labels.items.len + 1, 64);
    while (leaves.items.len < leaf_words) {
        try leaves.append(output_allocator, 0);
    }

    const owned_leaves = try leaves.toOwnedSlice(output_allocator);
    errdefer output_allocator.free(owned_leaves);
    const owned_label_bitmap = try label_bitmap.toOwnedSlice(output_allocator);
    errdefer output_allocator.free(owned_label_bitmap);
    const owned_labels = try labels.toOwnedSlice(output_allocator);
    errdefer output_allocator.free(owned_labels);

    var set = srs_matcher.SuccinctSet{
        .leaves = owned_leaves,
        .label_bitmap = owned_label_bitmap,
        .labels = owned_labels,
        .ranks = &[_]i32{},
        .selects = &[_]i32{},
    };
    try set.init(output_allocator);
    return set;
}
