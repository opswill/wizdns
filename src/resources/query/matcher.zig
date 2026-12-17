// Runtime LOUDS succinct set matchers for sing-box SRS domain and AdGuard rules.
const std = @import("std");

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

    /// 反转域名字节，与构建期使用的 trie key 保持一致。
    pub fn match(self: *const DomainMatcher, domain: []const u8) bool {
        var reverse_buf: [255]u8 = undefined;
        const reversed = reverseDomain(&reverse_buf, domain) orelse return false;
        return self.has(reversed);
    }

    fn has(self: *const DomainMatcher, key: []const u8) bool {
        // 使用 LOUDS 位图在不展开树结构的情况下完成节点跳转。
        var node_id: usize = 0;
        var bm_idx: usize = 0;
        var i: usize = 0;
        while (i < key.len) : (i += 1) {
            const current_char = key[i];
            while (true) : (bm_idx += 1) {
                if (self.set.getBit(self.set.label_bitmap, bm_idx) != 0) {
                    return false;
                }
                const next_label = self.set.labels[bm_idx - node_id];
                if (next_label == prefixLabel) {
                    return true;
                }
                if (next_label == rootLabel) {
                    const next_node_id = self.set.countZeros(self.set.label_bitmap, self.set.ranks, bm_idx + 1);
                    const has_next = self.set.getBit(self.set.leaves, next_node_id) != 0;
                    if (current_char == '.' and has_next) {
                        return true;
                    }
                }
                if (next_label == current_char) {
                    break;
                }
            }
            node_id = self.set.countZeros(self.set.label_bitmap, self.set.ranks, bm_idx + 1);
            bm_idx = self.set.selectIthOne(self.set.label_bitmap, self.set.ranks, self.set.selects, node_id - 1) + 1;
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
    pub fn match(self: *const AdGuardMatcher, domain: []const u8) bool {
        var reverse_buf: [255]u8 = undefined;
        const reversed = reverseDomain(&reverse_buf, domain) orelse return false;
        var budget = initialAdGuardMatchBudget(reversed.len);
        return self.has(reversed, 0, 0, &budget);
    }

    fn has(self: *const AdGuardMatcher, key: []const u8, node_id: usize, bm_idx: usize, budget: *usize) bool {
        // 共享预算按“状态展开次数”限流，避免多通配符规则在长域名上指数回溯。
        if (!consumeAdGuardMatchBudget(budget)) return false;
        var cur_node_id = node_id;
        var cur_bm_idx = bm_idx;
        var i: usize = 0;
        while (i < key.len) : (i += 1) {
            const current_char = key[i];
            while (true) : (cur_bm_idx += 1) {
                if (self.set.getBit(self.set.label_bitmap, cur_bm_idx) != 0) {
                    return false;
                }
                const next_label = self.set.labels[cur_bm_idx - cur_node_id];
                if (next_label == prefixLabel) {
                    return true;
                }
                if (next_label == rootLabel) {
                    const next_node_id = self.set.countZeros(self.set.label_bitmap, self.set.ranks, cur_bm_idx + 1);
                    const has_next = self.set.getBit(self.set.leaves, next_node_id) != 0;
                    if (current_char == '.' and has_next) return true;
                }
                if (next_label == current_char) {
                    break;
                }
                if (next_label == anyLabel or next_label == suffixLabel) {
                    const next_node_id = self.set.countZeros(self.set.label_bitmap, self.set.ranks, cur_bm_idx + 1);
                    const next_bm_idx = self.set.selectIthOne(self.set.label_bitmap, self.set.ranks, self.set.selects, next_node_id - 1) + 1;
                    if (self.has(key[i..], next_node_id, next_bm_idx, budget)) return true;
                    var j: usize = i + 1;
                    while (j <= key.len) : (j += 1) {
                        if (self.has(key[j..], next_node_id, next_bm_idx, budget)) return true;
                    }
                }
            }
            cur_node_id = self.set.countZeros(self.set.label_bitmap, self.set.ranks, cur_bm_idx + 1);
            cur_bm_idx = self.set.selectIthOne(self.set.label_bitmap, self.set.ranks, self.set.selects, cur_node_id - 1) + 1;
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
                const next_node_id = self.set.countZeros(self.set.label_bitmap, self.set.ranks, cur_bm_idx + 1);
                const next_bm_idx = self.set.selectIthOne(self.set.label_bitmap, self.set.ranks, self.set.selects, next_node_id - 1) + 1;
                return self.has(&[_]u8{}, next_node_id, next_bm_idx, budget);
            }
        }
    }

    pub fn deinit(self: *AdGuardMatcher, allocator: std.mem.Allocator) void {
        self.set.deinit(allocator);
    }
};

pub const SuccinctSet = struct {
    leaves: []u64,
    label_bitmap: []u64,
    labels: []u8,
    ranks: []i32,
    selects: []i32,

    pub fn init(self: *SuccinctSet, allocator: std.mem.Allocator) !void {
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

    fn countZeros(_: *const SuccinctSet, bm: []const u64, ranks: []const i32, i: usize) usize {
        return i - @as(usize, @intCast(rank64(bm, ranks, @intCast(i))));
    }

    fn selectIthOne(_: *const SuccinctSet, bm: []const u64, ranks: []const i32, selects: []const i32, i: usize) usize {
        return @intCast(selectSampledR64(bm, selects, ranks, @intCast(i)));
    }
};

/// 深拷贝 SuccinctSet（包含索引重建）。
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

/// 深拷贝 DomainMatcher。
pub fn cloneDomainMatcher(allocator: std.mem.Allocator, matcher: DomainMatcher) !DomainMatcher {
    return .{ .set = try cloneSuccinctSet(allocator, matcher.set) };
}

/// 深拷贝 AdGuardMatcher。
pub fn cloneAdGuardMatcher(allocator: std.mem.Allocator, matcher: AdGuardMatcher) !AdGuardMatcher {
    return .{ .set = try cloneSuccinctSet(allocator, matcher.set) };
}

fn rank64(words: []const u64, rindex: []const i32, i: i32) i32 {
    const word_i: usize = @intCast(i >> 6);
    const j: u32 = @intCast(i & 63);
    const n: i32 = rankBeforeWord(words, rindex, word_i);
    const w: u64 = words[word_i];
    const c1: i32 = n + @as(i32, @intCast(@popCount(w & mask[j])));
    return c1;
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
    while (rankBeforeWord(words, rank_index, @intCast(word_i + 1)) <= i) : (word_i += 1) {}
    var ww: u64 = words[@intCast(word_i)];
    const base: i32 = word_i << 6;
    var find_ith: i32 = i - rankBeforeWord(words, rank_index, @intCast(word_i));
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

const mask = blk: {
    var m: [65]u64 = undefined;
    var i: usize = 0;
    while (i < 65) : (i += 1) {
        m[i] = if (i == 64) std.math.maxInt(u64) else (@as(u64, 1) << @intCast(i)) - 1;
    }
    break :blk m;
};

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

fn reverseDomain(buf: *[255]u8, domain: []const u8) ?[]const u8 {
    if (domain.len > buf.len) return null;
    var i: usize = 0;
    while (i < domain.len) : (i += 1) {
        buf[i] = domain[domain.len - 1 - i];
    }
    return buf[0..domain.len];
}
