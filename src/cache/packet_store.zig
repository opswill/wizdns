// Stores immutable DNS packets in sharded CLOCK-managed cache entries.

const std = @import("std");
const compat_atomic = @import("../platform/mod.zig").compat.atomic;
const cache_packet = @import("../wire/dns/cache_packet.zig");
const shard_limits = @import("shard_limits.zig");
const platform = @import("../platform/mod.zig");

const ResponseLayout = @import("../wire/dns/response_validation.zig").Layout;
const epoch = @import("policy_epoch.zig");
const MAX_SHARDS: usize = 16;

pub const Options = struct {
    max_entries: ?usize,
    max_bytes: ?u64,
    max_entry_size: usize,
    min_ttl: u32,
    max_ttl: u32,
    negative_max_ttl: u32,
    stale_ttl: ?u32,
    stale_reply_ttl: u32,
    prefetch_threshold: ?f64,
    refresh_timeout_ms: u32,
};

pub const LookupResult = struct {
    generation: u64,
    packet: []u8,
    is_stale: bool,
    needs_prefetch: bool,
    refresh_timeout_ms: u32,
};

pub const Stats = struct {
    bypasses: u64 = 0,
    allocation_failures: u64 = 0,
    hits: u64 = 0,
    misses: u64 = 0,
    policy_invalid_misses: u64 = 0,
    expired_misses: u64 = 0,
    stale_hits: u64 = 0,
    prefetch_hits: u64 = 0,
    uncacheable: u64 = 0,
    evictions: u64 = 0,
    entries: usize = 0,
    total_bytes: usize = 0,

    pub fn hitRate(self: Stats) f64 {
        const total = self.hits + self.misses;
        if (total == 0) return 0;
        return @as(f64, @floatFromInt(self.hits)) / @as(f64, @floatFromInt(total));
    }
};

const AtomicStats = struct {
    allocation_failures: compat_atomic.Value(u64) = .init(0),
    hits: compat_atomic.Value(u64) = .init(0),
    misses: compat_atomic.Value(u64) = .init(0),
    policy_invalid_misses: compat_atomic.Value(u64) = .init(0),
    expired_misses: compat_atomic.Value(u64) = .init(0),
    stale_hits: compat_atomic.Value(u64) = .init(0),
    prefetch_hits: compat_atomic.Value(u64) = .init(0),
    evictions: compat_atomic.Value(u64) = .init(0),
    entries: compat_atomic.Value(u64) = .init(0),
    total_bytes: compat_atomic.Value(u64) = .init(0),
};

const Entry = struct {
    clock_prev: ?*Entry,
    clock_next: ?*Entry,
    referenced: std.atomic.Value(u8),
    allocation: []align(@alignOf(u64)) u8,
    key_offset: usize,
    key_len: usize,
    packet_offset: usize,
    packet_len: usize,
    ttl_offset: usize,
    ttl_len: usize,
    question_patch: cache_packet.QuestionPatch,
    stored_at_ns: u64,
    expires_at_ns: u64,
    original_lifetime: u32,
    policy_epoch: u64,
    generation: u64 = 0,

    const Layout = struct {
        key_offset: usize,
        packet_offset: usize,
        ttl_offset: usize,
        owned_len: usize,
    };

    fn layout(key_len: usize, packet_len: usize, ttl_count: usize) !Layout {
        const key_offset = @sizeOf(Entry);
        const packet_offset = try std.math.add(usize, key_offset, key_len);
        const ttl_offset = std.mem.alignForward(
            usize,
            try std.math.add(usize, packet_offset, packet_len),
            @alignOf(cache_packet.TtlField),
        );
        const ttl_bytes = try std.math.mul(usize, ttl_count, @sizeOf(cache_packet.TtlField));
        return .{
            .key_offset = key_offset,
            .packet_offset = packet_offset,
            .ttl_offset = ttl_offset,
            .owned_len = try std.math.add(usize, ttl_offset, ttl_bytes),
        };
    }

    fn create(
        allocator: std.mem.Allocator,
        key: []const u8,
        packet: []const u8,
        analysis: cache_packet.Analysis,
        options: Options,
        policy_epoch: u64,
        allocation_layout: Layout,
    ) !*Entry {
        const allocation = try allocator.alignedAlloc(u8, .of(u64), allocation_layout.owned_len);
        errdefer allocator.free(allocation);

        const entry: *Entry = @ptrCast(allocation.ptr);
        var lifetime = analysis.lifetime;
        const effective_min_ttl = if (analysis.classification == .positive) options.min_ttl else 0;
        if (effective_min_ttl != 0) lifetime = @max(lifetime, effective_min_ttl);
        if (options.max_ttl != 0) lifetime = @min(lifetime, options.max_ttl);
        const now = platform.compat.time.monotonicNs();
        entry.* = .{
            .clock_prev = null,
            .clock_next = null,
            .referenced = std.atomic.Value(u8).init(1),
            .allocation = allocation,
            .key_offset = allocation_layout.key_offset,
            .key_len = key.len,
            .packet_offset = allocation_layout.packet_offset,
            .packet_len = packet.len,
            .ttl_offset = allocation_layout.ttl_offset,
            .ttl_len = analysis.ttl_offsets.len,
            .question_patch = analysis.question_patch,
            .stored_at_ns = now,
            .expires_at_ns = now +| @as(u64, lifetime) * std.time.ns_per_s,
            .original_lifetime = lifetime,
            .policy_epoch = policy_epoch,
        };
        @memcpy(entry.keyMut(), key);
        @memcpy(entry.packetMut(), packet);
        // Negative replies must not advertise a TTL beyond their cache lifetime.
        const effective_max_ttl = if (analysis.classification == .positive) options.max_ttl else lifetime;
        analysis.fillTtls(packet, effective_min_ttl, effective_max_ttl, entry.ttlFieldsMut());
        return entry;
    }

    fn destroy(self: *Entry, allocator: std.mem.Allocator) void {
        const allocation = self.allocation;
        allocator.free(allocation);
    }

    fn keyBytes(self: *const Entry) []const u8 {
        return self.allocation[self.key_offset .. self.key_offset + self.key_len];
    }

    fn keyMut(self: *Entry) []u8 {
        return self.allocation[self.key_offset .. self.key_offset + self.key_len];
    }

    fn packetBytes(self: *const Entry) []const u8 {
        return self.allocation[self.packet_offset .. self.packet_offset + self.packet_len];
    }

    fn packetMut(self: *Entry) []u8 {
        return self.allocation[self.packet_offset .. self.packet_offset + self.packet_len];
    }

    fn ttlFields(self: *const Entry) []const cache_packet.TtlField {
        const bytes = self.allocation[self.ttl_offset .. self.ttl_offset + self.ttl_len * @sizeOf(cache_packet.TtlField)];
        const aligned: []align(@alignOf(cache_packet.TtlField)) const u8 = @alignCast(bytes);
        return std.mem.bytesAsSlice(cache_packet.TtlField, aligned);
    }

    fn ttlFieldsMut(self: *Entry) []cache_packet.TtlField {
        const bytes = self.allocation[self.ttl_offset .. self.ttl_offset + self.ttl_len * @sizeOf(cache_packet.TtlField)];
        const aligned: []align(@alignOf(cache_packet.TtlField)) u8 = @alignCast(bytes);
        return std.mem.bytesAsSlice(cache_packet.TtlField, aligned);
    }
};

const SeededStringContext = struct {
    seed: u64,

    pub fn hash(self: SeededStringContext, key: []const u8) u64 {
        return std.hash.Wyhash.hash(self.seed, key);
    }

    pub fn eql(_: SeededStringContext, a: []const u8, b: []const u8) bool {
        return std.mem.eql(u8, a, b);
    }
};

const PrehashedStringAdapter = struct {
    hash_value: u64,

    pub fn hash(self: PrehashedStringAdapter, _: []const u8) u64 {
        return self.hash_value;
    }

    pub fn eql(_: PrehashedStringAdapter, a: []const u8, b: []const u8) bool {
        return std.mem.eql(u8, a, b);
    }
};

const ShardMap = std.HashMapUnmanaged([]const u8, *Entry, SeededStringContext, std.hash_map.default_max_load_percentage);

const Shard = struct {
    lock: std.Io.RwLock = .init,
    map: ShardMap = .empty,
    counters: AtomicStats = .{},
    clock_hand: ?*Entry = null,
    generation: u64 = 0,
    allocator: std.mem.Allocator,
    max_entries: usize,
    max_bytes: usize,
    bytes: usize = 0,

    fn init(allocator: std.mem.Allocator, max_entries: usize, max_bytes: usize) Shard {
        return .{
            .allocator = allocator,
            .max_entries = max_entries,
            .max_bytes = max_bytes,
        };
    }

    fn deinit(self: *Shard) void {
        var it = self.map.valueIterator();
        while (it.next()) |entry| entry.*.destroy(self.allocator);
        self.map.deinit(self.allocator);
        self.clock_hand = null;
        self.bytes = 0;
    }

    fn link(self: *Shard, entry: *Entry) void {
        const hand = self.clock_hand orelse {
            entry.clock_prev = entry;
            entry.clock_next = entry;
            self.clock_hand = entry;
            return;
        };
        const tail = hand.clock_prev.?;
        entry.clock_prev = tail;
        entry.clock_next = hand;
        tail.clock_next = entry;
        hand.clock_prev = entry;
    }

    fn unlink(self: *Shard, entry: *Entry) void {
        if (entry.clock_next == entry) {
            self.clock_hand = null;
        } else {
            entry.clock_prev.?.clock_next = entry.clock_next;
            entry.clock_next.?.clock_prev = entry.clock_prev;
            if (self.clock_hand == entry) self.clock_hand = entry.clock_next;
        }
        entry.clock_prev = null;
        entry.clock_next = null;
    }

    fn remove(self: *Shard, entry: *Entry, adapter: anytype) void {
        const owned_len = entry.allocation.len;
        _ = self.map.removeAdapted(entry.keyBytes(), adapter);
        self.unlink(entry);
        self.bytes -= owned_len;
        entry.destroy(self.allocator);
    }

    fn isDead(entry: *const Entry, policy_epoch: u64, now: u64, stale_ttl_ns: u64) bool {
        if (entry.policy_epoch != policy_epoch) return true;
        if (now < entry.expires_at_ns) return false;
        return stale_ttl_ns == 0 or now >= entry.expires_at_ns +| stale_ttl_ns;
    }

    fn evictOne(self: *Shard, map_ctx: SeededStringContext, policy_epoch: u64, now: u64, stale_ttl_ns: u64) void {
        var hand = self.clock_hand.?;
        // Bound second chances per victim even if a whole hot shard was referenced.
        var remaining: usize = 32;
        while (remaining != 0 and !isDead(hand, policy_epoch, now, stale_ttl_ns) and hand.referenced.swap(0, .acq_rel) != 0) {
            remaining -= 1;
            hand = hand.clock_next.?;
            self.clock_hand = hand;
        }
        return self.remove(hand, map_ctx);
    }
};

pub const PacketStore = struct {
    shards: [MAX_SHARDS]Shard,
    shard_count: usize,
    allocator: std.mem.Allocator,
    options: Options,
    hash_seed: u64,
    bypasses: compat_atomic.Value(u64),
    uncacheable: compat_atomic.Value(u64),

    pub fn init(allocator: std.mem.Allocator, options: Options) !*PacketStore {
        const max_ttl = @import("../wire/dns/response_record.zig").MAX_TTL;
        if (options.min_ttl > max_ttl or options.max_ttl > max_ttl or options.negative_max_ttl > max_ttl or options.stale_reply_ttl > max_ttl) return error.InvalidCacheTtlRange;
        if (options.max_entries == 0 or options.max_bytes == 0 or (options.max_entries == null and options.max_bytes == null)) return error.InvalidCacheSize;
        const self = try allocator.create(PacketStore);
        errdefer allocator.destroy(self);
        const minimum_max_entry = try Entry.layout(0, options.max_entry_size, 0);
        const max_entries = options.max_entries orelse std.math.maxInt(usize);
        const shard_count = shard_limits.shardCount(max_entries, options.max_bytes, minimum_max_entry.owned_len, MAX_SHARDS);
        if (options.max_bytes != null) {
            if (minimum_max_entry.owned_len > shard_limits.bytesForShard(options.max_bytes, shard_count, 0)) return error.InvalidCacheEntryBudget;
        }
        for (&self.shards, 0..) |*shard, idx| {
            shard.* = Shard.init(
                allocator,
                shard_limits.entriesForShard(max_entries, shard_count, idx),
                shard_limits.bytesForShard(options.max_bytes, shard_count, idx),
            );
        }
        self.shard_count = shard_count;
        self.allocator = allocator;
        self.options = options;
        self.hash_seed = platform.compat.random.fastSeed();
        self.bypasses = .init(0);
        self.uncacheable = .init(0);
        return self;
    }

    pub fn deinit(self: *PacketStore) void {
        for (&self.shards) |*shard| shard.deinit();
        self.allocator.destroy(self);
    }

    fn shardForHash(self: *PacketStore, hash: u64) *Shard {
        // HashMap uses low bits for buckets and high bits for fingerprints.
        const middle: u32 = @truncate(hash >> 24);
        return &self.shards[@intCast((@as(u64, middle) * self.shard_count) >> 32)];
    }

    /// A queued refresh may outlive its entry. This probe does not count as a client read.
    pub fn refreshCurrent(self: *PacketStore, key: []const u8, policy_epoch: u64, generation: u64) bool {
        const hash = std.hash.Wyhash.hash(self.hash_seed, key);
        const shard = self.shardForHash(hash);
        shard.lock.lockSharedUncancelable(std.Options.debug_io);
        defer shard.lock.unlockShared(std.Options.debug_io);
        const entry = shard.map.getAdapted(key, PrehashedStringAdapter{ .hash_value = hash }) orelse return false;
        return entry.generation == generation and entry.policy_epoch == policy_epoch and epoch.current() == policy_epoch;
    }

    pub fn lookup(
        self: *PacketStore,
        key: []const u8,
        request: []const u8,
        policy_epoch: u64,
        allocator: std.mem.Allocator,
    ) std.mem.Allocator.Error!?LookupResult {
        const hash = std.hash.Wyhash.hash(self.hash_seed, key);
        const shard = self.shardForHash(hash);
        const adapter = PrehashedStringAdapter{ .hash_value = hash };
        shard.lock.lockSharedUncancelable(std.Options.debug_io);
        const entry = shard.map.getAdapted(key, adapter) orelse {
            shard.lock.unlockShared(std.Options.debug_io);
            _ = shard.counters.misses.fetchAdd(1, .monotonic);
            return null;
        };

        if (entry.policy_epoch != policy_epoch or policy_epoch != epoch.current()) {
            shard.lock.unlockShared(std.Options.debug_io);
            _ = shard.counters.misses.fetchAdd(1, .monotonic);
            _ = shard.counters.policy_invalid_misses.fetchAdd(1, .monotonic);
            return null;
        }

        const now = platform.compat.time.monotonicNs();
        const stale_ttl_s = self.options.stale_ttl orelse 0;
        const stale_deadline = entry.expires_at_ns +| @as(u64, stale_ttl_s) * std.time.ns_per_s;
        const is_expired = now >= entry.expires_at_ns;
        if (is_expired and (stale_ttl_s == 0 or now >= stale_deadline)) {
            shard.lock.unlockShared(std.Options.debug_io);
            _ = shard.counters.misses.fetchAdd(1, .monotonic);
            _ = shard.counters.expired_misses.fetchAdd(1, .monotonic);
            return null;
        }
        if (!cache_packet.questionCanPatch(request, entry.packetBytes(), entry.question_patch)) {
            shard.lock.unlockShared(std.Options.debug_io);
            _ = shard.counters.misses.fetchAdd(1, .monotonic);
            return null;
        }

        // The copy must stay under the lock because eviction frees the entry.
        const copy = allocator.dupe(u8, entry.packetBytes()) catch |err| {
            shard.lock.unlockShared(std.Options.debug_io);
            _ = shard.counters.allocation_failures.fetchAdd(1, .monotonic);
            return err;
        };
        const generation = entry.generation;
        const question_patch = entry.question_patch;
        cache_packet.patchTtls(
            copy,
            entry.ttlFields(),
            (now -| entry.stored_at_ns) / std.time.ns_per_s,
            if (is_expired) self.options.stale_reply_ttl else null,
        );
        const remaining = entry.expires_at_ns -| now;
        const needs_prefetch = !is_expired and if (self.options.prefetch_threshold) |threshold|
            @as(f64, @floatFromInt(remaining)) / @as(f64, @floatFromInt(@as(u64, entry.original_lifetime) * std.time.ns_per_s)) < threshold
        else
            false;
        if (entry.referenced.load(.monotonic) == 0) entry.referenced.store(1, .monotonic);
        shard.lock.unlockShared(std.Options.debug_io);

        if (copy.len >= 2 and request.len >= 2) @memcpy(copy[0..2], request[0..2]);
        const start = question_patch.offset;
        const end = start + question_patch.len;
        @memcpy(copy[start..end], request[start..end]);
        _ = shard.counters.hits.fetchAdd(1, .monotonic);
        if (is_expired) _ = shard.counters.stale_hits.fetchAdd(1, .monotonic);
        if (needs_prefetch) _ = shard.counters.prefetch_hits.fetchAdd(1, .monotonic);
        return .{
            .generation = generation,
            .packet = copy,
            .is_stale = is_expired,
            .needs_prefetch = needs_prefetch,
            .refresh_timeout_ms = self.options.refresh_timeout_ms,
        };
    }

    fn invalidateRefresh(self: *PacketStore, key: []const u8, policy_epoch: u64, generation: u64) !void {
        const hash = std.hash.Wyhash.hash(self.hash_seed, key);
        const shard = self.shardForHash(hash);
        const adapter = PrehashedStringAdapter{ .hash_value = hash };
        shard.lock.lockUncancelable(std.Options.debug_io);
        defer shard.lock.unlock(std.Options.debug_io);
        const entry = shard.map.getAdapted(key, adapter) orelse return error.Superseded;
        if (entry.generation != generation or entry.policy_epoch != policy_epoch or epoch.current() != policy_epoch) return error.Superseded;
        shard.remove(entry, adapter);
        shard.counters.entries.store(shard.map.count(), .monotonic);
        shard.counters.total_bytes.store(shard.bytes, .monotonic);
    }

    pub const Write = struct {
        allow_store: bool = true,
        policy_epoch: u64,
        expected_generation: ?u64 = null,
        layout: ?ResponseLayout = null,
    };

    pub fn store(
        self: *PacketStore,
        key: []const u8,
        response: []const u8,
        requested_type: u16,
        write: Write,
    ) !bool {
        const policy_epoch = write.policy_epoch;
        const oversized = response.len > self.options.max_entry_size;
        if (oversized and write.expected_generation == null) {
            _ = self.uncacheable.fetchAdd(1, .monotonic);
            return false;
        }
        var offsets: cache_packet.TtlOffsets = undefined;
        const analysis = cache_packet.analyze(response, requested_type, self.options.negative_max_ttl, write.layout, &offsets) catch |err| {
            if (err == error.ZeroLifetime or (!write.allow_store and err == error.MissingNegativeSoa)) {
                if (write.expected_generation) |generation| try self.invalidateRefresh(key, policy_epoch, generation);
            }
            _ = self.uncacheable.fetchAdd(1, .monotonic);
            return false;
        };
        if (!write.allow_store) {
            if (write.expected_generation) |generation| try self.invalidateRefresh(key, policy_epoch, generation);
            return false;
        }
        if (oversized) {
            _ = self.uncacheable.fetchAdd(1, .monotonic);
            return false;
        }
        const hash = std.hash.Wyhash.hash(self.hash_seed, key);
        const shard = self.shardForHash(hash);
        const map_ctx = SeededStringContext{ .seed = self.hash_seed };
        const adapter = PrehashedStringAdapter{ .hash_value = hash };
        const allocation_layout = try Entry.layout(key.len, response.len, analysis.ttl_offsets.len);
        if (allocation_layout.owned_len > shard.max_bytes) {
            _ = self.uncacheable.fetchAdd(1, .monotonic);
            return false;
        }
        const entry = Entry.create(self.allocator, key, response, analysis, self.options, policy_epoch, allocation_layout) catch |err| {
            if (err == error.OutOfMemory) _ = shard.counters.allocation_failures.fetchAdd(1, .monotonic);
            return err;
        };
        var owned = true;
        defer if (owned) entry.destroy(self.allocator);
        const stale_ttl_ns = @as(u64, self.options.stale_ttl orelse 0) * std.time.ns_per_s;

        shard.lock.lockUncancelable(std.Options.debug_io);
        defer shard.lock.unlock(std.Options.debug_io);
        // Never unlink a newer answer for an obsolete policy or refresh.
        if (policy_epoch != epoch.current()) return error.Superseded;
        const existing = shard.map.getAdapted(key, adapter);
        if (write.expected_generation) |expected| {
            if (existing == null or existing.?.generation != expected) return error.Superseded;
        }
        if (existing) |old| {
            shard.remove(old, adapter);
        } else if (shard.map.count() < shard.max_entries and entry.allocation.len <= shard.max_bytes - shard.bytes) {
            shard.map.ensureUnusedCapacityContext(shard.allocator, 1, map_ctx) catch |err| {
                _ = shard.counters.allocation_failures.fetchAdd(1, .monotonic);
                return err;
            };
        }
        while (shard.map.count() >= shard.max_entries or entry.allocation.len > shard.max_bytes - shard.bytes) {
            shard.evictOne(map_ctx, policy_epoch, entry.stored_at_ns, stale_ttl_ns);
            _ = shard.counters.evictions.fetchAdd(1, .monotonic);
        }
        shard.generation +%= 1;
        entry.generation = shard.generation;
        shard.link(entry);
        const gop = shard.map.getOrPutAssumeCapacityAdapted(entry.keyBytes(), adapter);
        gop.key_ptr.* = entry.keyBytes();
        gop.value_ptr.* = entry;
        shard.bytes += entry.allocation.len;
        shard.counters.entries.store(shard.map.count(), .monotonic);
        shard.counters.total_bytes.store(shard.bytes, .monotonic);
        owned = false;
        return true;
    }

    pub fn noteBypass(self: *PacketStore) void {
        _ = self.bypasses.fetchAdd(1, .monotonic);
    }

    pub fn stats(self: *const PacketStore) Stats {
        var result = Stats{
            .bypasses = self.bypasses.load(.monotonic),
            .uncacheable = self.uncacheable.load(.monotonic),
        };
        for (self.shards[0..self.shard_count]) |*shard| {
            inline for (@typeInfo(AtomicStats).@"struct".field_names) |field| {
                @field(result, field) += @intCast(@field(shard.counters, field).load(.monotonic));
            }
        }
        return result;
    }
};
