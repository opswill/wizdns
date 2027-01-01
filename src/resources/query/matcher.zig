// Runtime LOUDS succinct set matchers for sing-box SRS domain and AdGuard rules.
const std = @import("std");

const dns_name = @import("../../wire/dns/name.zig");
const max_name_bytes = dns_name.MAX_PRESENTATION_BYTES;
const prefixLabel: u8 = '\r';
const rootLabel: u8 = '\n';
const anyLabel: u8 = '*';
const suffixLabel: u8 = '\x08';
const ADGUARD_MATCH_BUDGET_BASE: usize = 128;
const ADGUARD_MATCH_BUDGET_PER_BYTE: usize = 16;
const ADGUARD_MATCH_BUDGET_MAX: usize = 2048;
const RANK_SAMPLE_SHIFT = 2;
const RANK_SAMPLE_WORDS = 1 << RANK_SAMPLE_SHIFT;
const SELECT_SAMPLE_SHIFT = 6;
const SELECT_SAMPLE_SIZE = 1 << SELECT_SAMPLE_SHIFT;

fn initialAdGuardMatchBudget(key_len: usize) usize {
    const scaled = std.math.add(usize, ADGUARD_MATCH_BUDGET_BASE, std.math.mul(usize, key_len, ADGUARD_MATCH_BUDGET_PER_BYTE) catch ADGUARD_MATCH_BUDGET_MAX) catch ADGUARD_MATCH_BUDGET_MAX;
    return @min(scaled, ADGUARD_MATCH_BUDGET_MAX);
}

fn consumeAdGuardMatchBudget(budget: *usize) bool {
    if (budget.* == 0) return false;
    budget.* -= 1;
    return true;
}

pub const DomainMatcher = struct {
    set: SuccinctSet,

    pub fn match(self: *const DomainMatcher, text: []const u8) bool {
        if (text.len > max_name_bytes) return false;
        if (self.set.has_utf8) return @call(.never_inline, matchUtf8, .{ self, text });
        return self.matchBytes(text);
    }

    fn matchBytes(self: *const DomainMatcher, domain: []const u8) bool {
        var node_id: usize = 0;
        var bm_idx: usize = 0;
        var remaining = domain.len;
        while (remaining != 0) {
            remaining -= 1;
            const current_char = domain[remaining];
            while (true) : (bm_idx += 1) {
                if (self.set.getBit(self.set.label_bitmap, bm_idx) != 0) {
                    return false;
                }
                const next_label = self.set.labels[bm_idx - node_id];
                if (next_label == prefixLabel) {
                    if (remaining + 1 == domain.len or domain[remaining + 1] != '.' or dns_name.isBoundary(domain, remaining + 1)) return true;
                }
                if (next_label == rootLabel) {
                    const next_node_id = childNode(bm_idx, node_id);
                    const has_next = self.set.getBit(self.set.leaves, next_node_id) != 0;
                    if (has_next and dns_name.isBoundary(domain, remaining)) {
                        return true;
                    }
                }
                if (next_label == current_char) {
                    break;
                }
            }
            const child = childNode(bm_idx, node_id);
            bm_idx = self.set.childStart(node_id, bm_idx, child);
            node_id = child;
        }
        if (self.set.getBit(self.set.leaves, node_id) != 0) {
            return true;
        }
        while (true) : (bm_idx += 1) {
            if (self.set.getBit(self.set.label_bitmap, bm_idx) != 0) {
                return false;
            }
            const next_label = self.set.labels[bm_idx - node_id];
            if (next_label == prefixLabel or next_label == rootLabel) {
                return true;
            }
        }
    }

    pub fn deinit(self: *DomainMatcher, allocator: std.mem.Allocator) void {
        self.set.deinit(allocator);
    }
};

pub const AdGuardMatcher = struct {
    set: SuccinctSet,

    /// Matches reversed domain bytes; root `suffixLabel` edges already explore all suffix positions.
    pub fn match(self: *const AdGuardMatcher, text: []const u8) bool {
        if (text.len > max_name_bytes) return false;
        if (self.set.has_utf8) return @call(.never_inline, matchUtf8, .{ self, text });
        return self.matchBytes(text);
    }

    fn matchBytes(self: *const AdGuardMatcher, domain: []const u8) bool {
        var budget = initialAdGuardMatchBudget(domain.len);
        return self.has(domain, 0, 0, &budget);
    }

    fn has(self: *const AdGuardMatcher, domain: []const u8, node_id: usize, bm_idx: usize, budget: *usize) bool {
        // Charge the shared budget per expanded state.
        if (!consumeAdGuardMatchBudget(budget)) return false;
        var cur_node_id = node_id;
        var cur_bm_idx = bm_idx;
        var remaining = domain.len;
        while (remaining != 0) {
            remaining -= 1;
            const current_char = domain[remaining];
            while (true) : (cur_bm_idx += 1) {
                if (self.set.getBit(self.set.label_bitmap, cur_bm_idx) != 0) {
                    return false;
                }
                const next_label = self.set.labels[cur_bm_idx - cur_node_id];
                if (next_label == prefixLabel) {
                    if (remaining + 1 == domain.len or domain[remaining + 1] != '.' or dns_name.isBoundary(domain, remaining + 1)) return true;
                }
                if (next_label == rootLabel) {
                    const next_node_id = childNode(cur_bm_idx, cur_node_id);
                    const has_next = self.set.getBit(self.set.leaves, next_node_id) != 0;
                    if (has_next and dns_name.isBoundary(domain, remaining)) return true;
                }
                if (next_label == current_char) {
                    break;
                }
                if (next_label == anyLabel or next_label == suffixLabel) {
                    if (remaining + 1 < domain.len and domain[remaining + 1] == '.' and !dns_name.isBoundary(domain, remaining + 1)) continue;
                    const next_node_id = childNode(cur_bm_idx, cur_node_id);
                    const next_bm_idx = self.set.childStart(cur_node_id, cur_bm_idx, next_node_id);
                    var end = remaining + 1;
                    while (true) : (end -= 1) {
                        if (self.has(domain[0..end], next_node_id, next_bm_idx, budget)) return true;
                        if (end == 0) break;
                    }
                }
            }
            const child = childNode(cur_bm_idx, cur_node_id);
            cur_bm_idx = self.set.childStart(cur_node_id, cur_bm_idx, child);
            cur_node_id = child;
        }
        if (self.set.getBit(self.set.leaves, cur_node_id) != 0) return true;
        while (true) : (cur_bm_idx += 1) {
            if (self.set.getBit(self.set.label_bitmap, cur_bm_idx) != 0) {
                return false;
            }
            const next_label = self.set.labels[cur_bm_idx - cur_node_id];
            if (next_label == prefixLabel or next_label == rootLabel or next_label == suffixLabel) {
                return true;
            }
            if (next_label == anyLabel) {
                const next_node_id = childNode(cur_bm_idx, cur_node_id);
                const next_bm_idx = self.set.childStart(cur_node_id, cur_bm_idx, next_node_id);
                return self.has(&[_]u8{}, next_node_id, next_bm_idx, budget);
            }
        }
    }

    pub fn deinit(self: *AdGuardMatcher, allocator: std.mem.Allocator) void {
        self.set.deinit(allocator);
    }
};

// Backward traversal must reverse code points while retaining the bytes of each rune.
fn matchUtf8(matcher: anytype, text: []const u8) bool {
    var buf: [max_name_bytes]u8 = undefined;
    for (text, 0..) |ch, i| {
        if (ch < 128) continue;
        @memcpy(buf[0..i], text[0..i]);
        const view = std.unicode.Utf8View.init(text[i..]) catch return false;
        var iter = view.iterator();
        var pos = i;
        while (iter.nextCodepointSlice()) |rune| {
            @memcpy(buf[pos..][0..rune.len], rune);
            std.mem.reverse(u8, buf[pos..][0..rune.len]);
            pos += rune.len;
        }
        return matcher.matchBytes(buf[0..text.len]);
    }
    return matcher.matchBytes(text);
}

pub const SuccinctSet = struct {
    has_utf8: bool = false,
    leaves: []u64,
    label_bitmap: []u64,
    labels: []u8,
    ranks: []i32,
    selects: []i32,

    pub fn init(self: *SuccinctSet, allocator: std.mem.Allocator) !void {
        for (self.labels) |ch| if (ch >= 128) {
            self.has_utf8 = true;
            break;
        };
        const result = try indexSelectSampledR64(allocator, self.label_bitmap);
        self.selects = result.selects;
        self.ranks = result.ranks;
    }

    pub fn deinit(self: *SuccinctSet, allocator: std.mem.Allocator) void {
        allocator.free(self.leaves);
        allocator.free(self.label_bitmap);
        allocator.free(self.labels);
        allocator.free(self.ranks);
        allocator.free(self.selects);
    }

    fn getBit(_: *const SuccinctSet, bm: []const u64, i: usize) u64 {
        return bm[i >> 6] & (@as(u64, 1) << @intCast(i & 63));
    }

    inline fn childStart(self: *const SuccinctSet, parent: usize, edge: usize, child: usize) usize {
        // If the child immediately follows its parent and this edge ends the row, skip select.
        if (child == parent + 1 and self.getBit(self.label_bitmap, edge + 1) != 0) return edge + 2;
        return @as(usize, @intCast(selectSampledR64(self.label_bitmap, self.selects, self.ranks, @intCast(child - 1)))) + 1;
    }
};

pub fn cloneSuccinctSet(allocator: std.mem.Allocator, set: SuccinctSet) !SuccinctSet {
    const leaves = try allocator.dupe(u64, set.leaves);
    errdefer allocator.free(leaves);
    const label_bitmap = try allocator.dupe(u64, set.label_bitmap);
    errdefer allocator.free(label_bitmap);
    const labels = try allocator.dupe(u8, set.labels);
    errdefer allocator.free(labels);

    var cloned = SuccinctSet{
        .leaves = leaves,
        .label_bitmap = label_bitmap,
        .labels = labels,
        .ranks = &[_]i32{},
        .selects = &[_]i32{},
    };
    try cloned.init(allocator);
    return cloned;
}

pub fn cloneDomainMatcher(allocator: std.mem.Allocator, matcher: DomainMatcher) !DomainMatcher {
    return .{ .set = try cloneSuccinctSet(allocator, matcher.set) };
}

pub fn cloneAdGuardMatcher(allocator: std.mem.Allocator, matcher: AdGuardMatcher) !AdGuardMatcher {
    return .{ .set = try cloneSuccinctSet(allocator, matcher.set) };
}

// Each preceding node contributes one delimiter bit. Edge zeroes number children from 1.
fn childNode(bit_index: usize, node_id: usize) usize {
    return bit_index - node_id + 1;
}

fn rankBeforeWord(words: []const u64, rindex: []const i32, word_i: usize) i32 {
    const sample_i = word_i >> RANK_SAMPLE_SHIFT;
    const base_word = sample_i << RANK_SAMPLE_SHIFT;
    var count = rindex[sample_i];
    var i = base_word;
    while (i < word_i) : (i += 1) {
        count += @as(i32, @intCast(@popCount(words[i])));
    }
    return count;
}

fn selectSampledR64(words: []const u64, select_index: []const i32, rank_index: []const i32, i: i32) i32 {
    var a: i32 = 0;
    var word_i: i32 = @intCast(select_index[@intCast(i >> SELECT_SAMPLE_SHIFT)] >> 6);
    var find_ith = i - rankBeforeWord(words, rank_index, @intCast(word_i));
    var ww = words[@intCast(word_i)];
    while (true) {
        const count: i32 = @popCount(ww);
        if (find_ith < count) break;
        find_ith -= count;
        word_i += 1;
        ww = words[@intCast(word_i)];
    }
    const base: i32 = word_i << 6;
    var offset: i32 = 0;
    var ones: i32 = @intCast(@popCount(@as(u32, @truncate(ww))));
    if (ones <= find_ith) {
        find_ith -= ones;
        offset |= 32;
        ww >>= 32;
    }
    ones = @intCast(@popCount(@as(u16, @truncate(ww))));
    if (ones <= find_ith) {
        find_ith -= ones;
        offset |= 16;
        ww >>= 16;
    }
    ones = @intCast(@popCount(@as(u8, @truncate(ww))));
    if (ones <= find_ith) {
        a = @as(i32, @intCast(select8_lookup[@as(usize, @intCast(((ww >> 5) & 0x7f8) | @as(u64, @intCast(find_ith - ones))))])) + offset + 8;
    } else {
        a = @as(i32, @intCast(select8_lookup[@as(usize, @intCast(((ww & 0xff) << 3) | @as(u64, @intCast(find_ith))))])) + offset;
    }
    return a + base;
}

fn indexSelectSampledR64(allocator: std.mem.Allocator, words: []const u64) !struct { selects: []i32, ranks: []i32 } {
    const l: usize = words.len << 6;

    var total_ones: usize = 0;
    for (words) |word| total_ones += @popCount(word);

    const selects = try allocator.alloc(i32, @divCeil(@as(usize, total_ones), SELECT_SAMPLE_SIZE));
    errdefer allocator.free(selects);

    var ith: usize = 0;
    var select_i: usize = 0;
    var i: usize = 0;
    while (i < l) : (i += 1) {
        if ((words[i >> 6] & (@as(u64, 1) << @intCast(i & 63))) != 0) {
            if ((ith & (SELECT_SAMPLE_SIZE - 1)) == 0) {
                selects[select_i] = @intCast(i);
                select_i += 1;
            }
            ith += 1;
        }
    }

    const ranks = try indexRankSampled(allocator, words);
    return .{ .selects = selects, .ranks = ranks };
}

fn indexRankSampled(allocator: std.mem.Allocator, words: []const u64) ![]i32 {
    const sample_count = (@divCeil(@as(usize, words.len), RANK_SAMPLE_WORDS)) + 1;
    const idx = try allocator.alloc(i32, sample_count);
    var n: i32 = 0;
    var sample_i: usize = 0;
    var i: usize = 0;
    while (i < words.len) : (i += 1) {
        if ((i & (RANK_SAMPLE_WORDS - 1)) == 0) {
            idx[sample_i] = n;
            sample_i += 1;
        }
        n += @as(i32, @intCast(@popCount(words[i])));
    }
    idx[sample_i] = n;
    return idx;
}

const select8_lookup = blk: {
    @setEvalBranchQuota(4000);
    var lookup: [256 * 8]u8 = undefined;
    var i: usize = 0;
    while (i < 256) : (i += 1) {
        var w: u8 = @intCast(i);
        var j: usize = 0;
        while (j < 8) : (j += 1) {
            const x: u8 = if (w == 0) 8 else @intCast(@ctz(w));
            if (w != 0) w &= w - 1;
            lookup[i * 8 + j] = x;
        }
    }
    break :blk lookup;
};
