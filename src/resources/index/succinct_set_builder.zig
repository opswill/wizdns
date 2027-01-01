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
        for (raw, 0..) |ch, i| {
            if (ch >= 128) {
                const view = try std.unicode.Utf8View.init(raw[i..]);
                var iter = view.iterator();
                var pos = raw.len - i;
                while (iter.nextCodepointSlice()) |rune| {
                    pos -= rune.len;
                    @memcpy(key[pos..][0..rune.len], rune);
                }
                break;
            }
            key[raw.len - 1 - i] = ch;
        }
        try self.list.append(self.allocator, key);
    }

    pub fn build(self: *Keys, output_allocator: std.mem.Allocator) !srs_matcher.SuccinctSet {
        const keys = self.list.items;
        if (keys.len == 0) return error.EmptyKeySet;
        // Reversed domains often share a suffix such as ".example" in the original input.
        var prefix: []const u8 = keys[0];
        for (keys[1..]) |key| {
            if (prefix.len == 0) break;
            if (std.mem.findDiff(u8, prefix, key)) |i| prefix = prefix[0..i];
        }
        std.sort.pdq([]u8, keys, prefix.len, struct {
            fn lessThan(skip: usize, a: []u8, b: []u8) bool {
                return std.mem.order(u8, a[skip..], b[skip..]) == .lt;
            }
        }.lessThan);

        var unique: usize = 0;
        var edges: usize = 0;
        for (keys) |key| {
            // In sorted order only the suffix beyond the previous common prefix adds edges.
            const shared = if (unique == 0) 0 else std.mem.findDiff(u8, keys[unique - 1], key) orelse {
                self.allocator.free(key);
                continue;
            };
            edges += key.len - shared;
            keys[unique] = key;
            unique += 1;
        }
        self.list.items.len = unique;
        return buildFromSortedKeys(self.allocator, output_allocator, self.list.items, edges);
    }
};

const QueueEntry = struct {
    s: usize,
    e: usize,
    col: usize,
};

fn setBit(words: []u64, index: usize) void {
    words[index >> 6] |= @as(u64, 1) << @intCast(index & 63);
}

fn buildFromSortedKeys(
    temp_allocator: std.mem.Allocator,
    output_allocator: std.mem.Allocator,
    keys: []const []const u8,
    edges: usize,
) !srs_matcher.SuccinctSet {
    const leaves = try output_allocator.alloc(u64, @divCeil(edges + 1, 64));
    errdefer output_allocator.free(leaves);
    @memset(leaves, 0);
    // LOUDS stores one zero per edge and one terminator per node, including the root.
    const bits = try std.math.add(usize, edges, edges + 1);
    const label_bitmap = try output_allocator.alloc(u64, @divCeil(bits, 64));
    errdefer output_allocator.free(label_bitmap);
    @memset(label_bitmap, 0);
    const labels = try output_allocator.alloc(u8, edges);
    errdefer output_allocator.free(labels);

    // Queued ranges are nonempty and disjoint, so their count cannot exceed the key count.
    var queue = try std.Deque(QueueEntry).initCapacity(temp_allocator, keys.len);
    defer queue.deinit(temp_allocator);
    queue.pushBackAssumeCapacity(.{ .s = 0, .e = keys.len, .col = 0 });

    var node: usize = 0;
    var edge: usize = 0;
    while (queue.popFront()) |entry| : (node += 1) {
        var s = entry.s;
        if (entry.col == keys[s].len) {
            s += 1;
            setBit(leaves, node);
        }
        while (s < entry.e) {
            const first = s;
            const label = keys[s][entry.col];
            s += 1;
            while (s < entry.e and keys[s][entry.col] == label) : (s += 1) {}
            queue.pushBackAssumeCapacity(.{ .s = first, .e = s, .col = entry.col + 1 });
            labels[edge] = label;
            edge += 1;
        }
        setBit(label_bitmap, node + edge);
    }
    std.debug.assert(edge == edges and node == edges + 1);

    var set = srs_matcher.SuccinctSet{
        .leaves = leaves,
        .label_bitmap = label_bitmap,
        .labels = labels,
        .ranks = &[_]i32{},
        .selects = &[_]i32{},
    };
    try set.init(output_allocator);
    return set;
}
