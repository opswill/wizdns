// observability/metrics_top_domains.zig - sampled top-domain tracking for metrics

const std = @import("std");
const compat_atomic = @import("../platform/mod.zig").compat.atomic;
const buckets = @import("metrics_buckets.zig");
const snapshots = @import("metrics_snapshots.zig");
const dns_name = @import("../wire/dns/name.zig");

pub const TOP_DOMAIN_SKETCH_DEPTH: usize = 4;
pub const TOP_DOMAIN_SKETCH_WIDTH: usize = 2048;
pub const TOP_DOMAIN_SAMPLE_MASK: u64 = 0b111;
const TOP_DOMAIN_SAMPLE_RATE: u64 = TOP_DOMAIN_SAMPLE_MASK + 1;
pub const TOP_DOMAIN_DECAY_UPDATES: u64 = 65536;

const TOP_DOMAIN_LIMIT = buckets.TOP_DOMAIN_LIMIT;
const TopDomainEntry = snapshots.TopDomainEntry;

const TOP_DOMAIN_HASH_SEEDS = [_]u64{
    0x9e3779b185ebca87,
    0xc2b2ae3d27d4eb4f,
    0x165667b19e3779f9,
    0x85ebca77c2b2ae63,
};

const TrackedTopDomain = struct {
    domain: [dns_name.MAX_PRESENTATION_BYTES]u8 = undefined,
    domain_len: usize = 0,
    hash: u64 = 0,
    occupied: bool = false,
    estimate: u64 = 0,

    fn name(self: *const TrackedTopDomain) []const u8 {
        return self.domain[0..self.domain_len];
    }
};

pub const TopDomainTracker = struct {
    mutex: std.Io.Mutex = .init,
    sketch: [TOP_DOMAIN_SKETCH_DEPTH][TOP_DOMAIN_SKETCH_WIDTH]u64 = @splat(@splat(0)),
    entries: [TOP_DOMAIN_LIMIT]TrackedTopDomain = @splat(.{}),
    sample_counter: compat_atomic.Value(u64) = compat_atomic.Value(u64).init(0),
    updates_since_decay: u64 = 0,
    decayed_observed_total: u64 = 0,

    pub fn observeSampled(self: *TopDomainTracker, io: std.Io, qname: []const u8) void {
        const seq = self.sample_counter.fetchAdd(1, .monotonic);
        if ((std.hash.Wyhash.hash(0, std.mem.asBytes(&seq)) & TOP_DOMAIN_SAMPLE_MASK) != 0) return;
        self.observeEstimate(io, qname, @intCast(TOP_DOMAIN_SAMPLE_RATE), false);
    }

    pub fn observe(self: *TopDomainTracker, io: std.Io, qname: []const u8) void {
        _ = self.sample_counter.fetchAdd(1, .monotonic);
        self.observeEstimate(io, qname, 1, true);
    }

    fn observeEstimate(self: *TopDomainTracker, io: std.Io, qname: []const u8, weight: u64, blocking: bool) void {
        var normalized_buf: [dns_name.MAX_PRESENTATION_BYTES]u8 = undefined;
        const normalized = dns_name.normalizeLowerWithoutTrailingDotInto(qname, &normalized_buf) catch return;

        if (blocking) {
            self.mutex.lockUncancelable(io);
        } else if (!self.mutex.tryLock()) {
            return;
        }
        defer self.mutex.unlock(io);

        self.updates_since_decay += 1;
        if (self.updates_since_decay >= TOP_DOMAIN_DECAY_UPDATES) {
            self.decayLocked();
            self.updates_since_decay = 0;
        }
        self.decayed_observed_total = self.decayed_observed_total +| weight;

        var estimate: u64 = std.math.maxInt(u64);
        var primary_hash: u64 = 0;
        inline for (0..TOP_DOMAIN_SKETCH_DEPTH) |depth_idx| {
            const hash = std.hash.Wyhash.hash(TOP_DOMAIN_HASH_SEEDS[depth_idx], normalized);
            if (depth_idx == 0) primary_hash = hash;
            const bucket: usize = @intCast(hash & (TOP_DOMAIN_SKETCH_WIDTH - 1));
            const counter = &self.sketch[depth_idx][bucket];
            counter.* = counter.* +| weight;
            estimate = @min(estimate, counter.*);
        }

        var empty_slot: ?usize = null;
        var min_slot: usize = 0;
        var min_estimate: u64 = std.math.maxInt(u64);

        for (&self.entries, 0..) |*entry, idx| {
            if (entry.occupied) {
                if (entry.hash == primary_hash and entry.domain_len == normalized.len and std.mem.eql(u8, entry.name(), normalized)) {
                    entry.estimate = estimate;
                    return;
                }
                if (entry.estimate < min_estimate) {
                    min_estimate = entry.estimate;
                    min_slot = idx;
                }
                continue;
            }

            if (empty_slot == null) empty_slot = idx;
        }

        if (empty_slot) |slot| {
            self.trackAt(slot, normalized, primary_hash, estimate);
            return;
        }

        if (estimate <= min_estimate) return;
        self.trackAt(min_slot, normalized, primary_hash, estimate);
    }

    pub fn snapshot(self: *const TopDomainTracker, allocator: std.mem.Allocator, io: std.Io) ![]TopDomainEntry {
        var top: [TOP_DOMAIN_LIMIT]TopDomainEntry = undefined;
        var domain_copies: [TOP_DOMAIN_LIMIT][dns_name.MAX_PRESENTATION_BYTES]u8 = undefined;
        var top_len: usize = 0;

        {
            const mutex = @constCast(&self.mutex);
            mutex.lockUncancelable(io);
            defer mutex.unlock(io);
            const observed_total = self.decayed_observed_total;

            for (&self.entries) |*entry| {
                if (!entry.occupied) continue;
                const domain = entry.name();
                @memcpy(domain_copies[top_len][0..domain.len], domain);
                top[top_len] = .{
                    .rank = 0,
                    .domain = domain_copies[top_len][0..domain.len],
                    .queries = @min(entry.estimate, observed_total),
                };
                top_len += 1;
            }
        }

        std.sort.pdq(TopDomainEntry, top[0..top_len], {}, struct {
            fn lessThan(_: void, lhs: TopDomainEntry, rhs: TopDomainEntry) bool {
                if (lhs.queries != rhs.queries) return lhs.queries > rhs.queries;
                return std.mem.order(u8, lhs.domain, rhs.domain) == .lt;
            }
        }.lessThan);

        const result = try allocator.alloc(TopDomainEntry, top_len);
        errdefer allocator.free(result);

        var produced: usize = 0;
        errdefer {
            var idx: usize = 0;
            while (idx < produced) : (idx += 1) {
                allocator.free(result[idx].domain);
            }
        }

        for (result, 0..) |*item, idx| {
            item.* = .{
                .rank = idx + 1,
                .domain = try allocator.dupe(u8, top[idx].domain),
                .queries = top[idx].queries,
            };
            produced += 1;
        }
        return result;
    }

    fn decayLocked(self: *TopDomainTracker) void {
        for (&self.sketch) |*row| {
            for (row) |*counter| counter.* >>= 1;
        }
        self.decayed_observed_total >>= 1;
        for (&self.entries) |*entry| {
            if (!entry.occupied) continue;
            entry.estimate >>= 1;
            if (entry.estimate == 0) {
                entry.occupied = false;
                entry.domain_len = 0;
            }
        }
    }

    fn trackAt(self: *TopDomainTracker, slot: usize, qname: []const u8, hash: u64, estimate: u64) void {
        const entry = &self.entries[slot];
        @memcpy(entry.domain[0..qname.len], qname);
        entry.domain_len = qname.len;
        entry.hash = hash;
        entry.occupied = true;
        entry.estimate = estimate;
    }
};
