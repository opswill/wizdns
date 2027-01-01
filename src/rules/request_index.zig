// rules/request_index.zig - compiled request-rule candidate index.

const std = @import("std");
const types = @import("../config/mod.zig").types;
const packet = @import("../wire/dns/mod.zig");
const request_match = @import("request_match.zig");

pub const NO_PROVEN: u32 = std.math.maxInt(u32);

pub const StepRef = struct {
    rule_index: u32,
    step_flat_index: u32,
    proven_node: u32 = NO_PROVEN,
};

const RefList = std.ArrayList(StepRef);
// The immutable map owns singleton references. Only shared keys need a list.
const Bucket = union(enum) { single: StepRef, multiple: u32 };
const QtypeMap = std.AutoHashMapUnmanaged(u16, Bucket);
const StringMap = std.StringHashMapUnmanaged(Bucket);

pub const RequestIndex = struct {
    allocator: std.mem.Allocator,
    shared_lists: std.ArrayList(RefList) = .empty,
    fallback: RefList = .empty,
    qname_fallback: RefList = .empty,
    qname_resource_fallback: RefList = .empty,
    mark_fallback: RefList = .empty,
    qtype: QtypeMap = .empty,
    listener: StringMap = .empty,
    qname_full: StringMap = .empty,
    // Lengths sharing the low byte only cause an extra full-key lookup.
    full_lengths: std.StaticBitSet(256) = .empty,
    qname_suffix: StringMap = .empty,
    domain_only: bool = false,
    qtype_only: bool = false,
    sole_qtype: ?struct { code: u16, refs: []const StepRef } = null,
    has_dotted_suffix: bool = false,
    has_bare_suffix: bool = false,
    min_suffix_len: u16 = std.math.maxInt(u16),
    max_suffix_len: u16 = 0,
    owned_keys: std.ArrayList([]u8) = .empty,

    pub fn addStep(self: *RequestIndex, gate: ?*const types.RequestMatch, rule_index: u32, flat_index: u32, gate_node: u32) !void {
        const ref = StepRef{ .rule_index = rule_index, .step_flat_index = flat_index };
        const leaf = gate orelse return self.fallback.append(self.allocator, ref);
        var hit = ref;
        hit.proven_node = gate_node;
        switch (leaf.*) {
            .qtype => |qtypes| try self.addQtypes(qtypes, hit),
            .listener => |listeners| try self.addStrings(&self.listener, listeners, hit, false, false),
            .mark => try self.mark_fallback.append(self.allocator, ref),
            .qname, .@"or" => {
                if (leaf.* == .qname and leaf.qname.resource != null)
                    return self.qname_resource_fallback.append(self.allocator, ref);
                try self.qname_fallback.append(self.allocator, ref);
                try self.addDomains(leaf, hit);
            },
            else => unreachable,
        }
    }

    pub fn finish(self: *RequestIndex, steps: usize, qtype_only: bool) void {
        self.domain_only = self.qname_fallback.items.len == steps;
        self.qtype_only = qtype_only and self.qtype.count() != 0;
        if (self.qtype_only and self.qtype.count() == 1) {
            // Borrow only after the map and shared lists have stopped growing.
            var it = self.qtype.iterator();
            const entry = it.next().?;
            self.sole_qtype = .{ .code = entry.key_ptr.*, .refs = self.references(entry.value_ptr) };
        }
    }

    pub fn deinit(self: *RequestIndex) void {
        self.qtype.deinit(self.allocator);
        self.listener.deinit(self.allocator);
        self.qname_full.deinit(self.allocator);
        self.qname_suffix.deinit(self.allocator);

        for (self.shared_lists.items) |*list| list.deinit(self.allocator);
        self.shared_lists.deinit(self.allocator);
        for (self.owned_keys.items) |key| self.allocator.free(key);
        self.owned_keys.deinit(self.allocator);
        self.mark_fallback.deinit(self.allocator);
        self.qname_resource_fallback.deinit(self.allocator);
        self.qname_fallback.deinit(self.allocator);
        self.fallback.deinit(self.allocator);
        self.* = .{ .allocator = self.allocator };
    }

    pub fn candidates(self: *const RequestIndex, context: *const request_match.RequestMatchContext, start_index: usize) CandidateSet {
        var set: CandidateSet = undefined;
        const ok = self.populateCandidates(&set, context, start_index);
        std.debug.assert(ok);
        return set;
    }

    /// Initializes a fresh candidate set. Returns false if the matched lists do not fit.
    pub fn populateCandidates(self: *const RequestIndex, set: anytype, context: *const request_match.RequestMatchContext, start_index: usize) bool {
        // Only lists below count are live. Avoid clearing the entire stack buffer on every query.
        set.count = 0;
        set.order = .unchecked;
        if (self.qtype_only) {
            const qt = context.query_type orelse return true;
            const refs = if (self.sole_qtype) |sole| blk: {
                if (qt != sole.code) return true;
                break :blk sole.refs;
            } else self.references(self.qtype.getPtr(qt) orelse return true);
            return set.tryAdd(if (start_index == 0) refs else sliceAfterRule(refs, @intCast(start_index - 1)));
        }
        if (self.qname_fallback.items.len != 0) {
            if (context.query_domain_lower) |domain| {
                const normalized = request_match.trimDomainTrailingDot(domain);
                // Unbounded inputs cannot use the DNS suffix list bound or prove a normalized hit.
                if (normalized.len > packet.name.MAX_PRESENTATION_BYTES or
                    (normalized.len > 1 and packet.name.isBoundary(normalized, normalized.len - 1)))
                {
                    if (!set.tryAdd(self.qname_fallback.items)) return false;
                } else {
                    const saved_count = set.count;
                    if (self.full_lengths.isSet(normalized.len & 255)) {
                        if (self.qname_full.getPtr(normalized)) |refs| {
                            if (!set.tryAdd(self.references(refs))) return false;
                        }
                    }
                    if (self.qname_suffix.count() != 0) {
                        switch (self.addSuffixCandidates(set, normalized)) {
                            .ok => {},
                            .overflow => return false,
                            .invalid_dots => {
                                set.count = saved_count;
                                if (!set.tryAdd(self.qname_fallback.items)) return false;
                            },
                        }
                    }
                }
            } else if (context.query_domain != null) {
                if (!set.tryAdd(self.qname_fallback.items)) return false;
            }
            if (self.domain_only) {
                if (start_index != 0) set.skipRule(@intCast(start_index - 1));
                return true;
            }
        }
        if (!set.tryAdd(self.fallback.items)) return false;

        if (self.qtype.count() != 0) if (context.query_type) |qt| {
            if (self.qtype.getPtr(qt)) |refs| {
                if (!set.tryAdd(self.references(refs))) return false;
            }
        };
        if (self.listener.count() != 0) if (context.listener_name) |listener_name| {
            if (self.listener.getPtr(listener_name)) |refs| {
                if (!set.tryAdd(self.references(refs))) return false;
            }
        };
        if (context.query_domain != null or context.query_domain_lower != null) {
            if (!set.tryAdd(self.qname_resource_fallback.items)) return false;
        }
        if (self.mark_fallback.items.len != 0) if (context.marks) |marks| {
            if (marks.count() != 0) set.addMarkFallback(self.mark_fallback.items, null);
        };
        if (start_index != 0) set.skipRule(@intCast(start_index - 1));
        return true;
    }

    const SuffixStatus = enum { ok, overflow, invalid_dots };

    fn addSuffixCandidates(self: *const RequestIndex, set: anytype, domain: []const u8) SuffixStatus {
        if (domain.len < self.min_suffix_len) return .ok;
        if (self.has_bare_suffix and domain.len <= self.max_suffix_len) {
            if (self.qname_suffix.getPtr(domain)) |refs| {
                if (!set.tryAdd(self.references(refs))) return .overflow;
            }
        }
        // A bare key starts one byte after a separator. A dotted key includes it.
        const first = domain.len -| (@as(usize, self.max_suffix_len) + 1);
        const end = domain.len -| (self.min_suffix_len -| @as(u8, @intFromBool(self.has_dotted_suffix)));
        for (first..end) |idx| {
            if (!packet.name.isBoundary(domain, idx)) continue;
            // Direct callers can supply non-DNS text with more than 127 labels.
            if (@TypeOf(set.*) == CandidateSet and set.count > 254) return .invalid_dots;
            if (idx > 0 and packet.name.isBoundary(domain, idx - 1)) return .invalid_dots;
            if (self.has_dotted_suffix) {
                if (self.qname_suffix.getPtr(domain[idx..])) |refs| {
                    if (!set.tryAdd(self.references(refs))) return .overflow;
                }
            }
            if (self.has_bare_suffix and idx + 1 < domain.len) {
                if (self.qname_suffix.getPtr(domain[idx + 1 ..])) |refs| {
                    if (!set.tryAdd(self.references(refs))) return .overflow;
                }
            }
        }
        return .ok;
    }

    fn addDomains(self: *RequestIndex, leaf: *const types.RequestMatch, hit: StepRef) !void {
        if (leaf.* == .@"or") {
            for (leaf.@"or") |*child| try self.addDomains(child, hit);
            return;
        }
        if (leaf.qname.full) |names| try self.addStrings(&self.qname_full, names, hit, true, false);
        if (leaf.qname.suffix) |names| try self.addStrings(&self.qname_suffix, names, hit, true, true);
    }

    fn references(self: *const RequestIndex, bucket: *const Bucket) []const StepRef {
        return switch (bucket.*) {
            .single => |*ref| @as(*const [1]StepRef, @ptrCast(ref)),
            .multiple => |idx| self.shared_lists.items[idx].items,
        };
    }

    inline fn appendMapRef(self: *RequestIndex, entry: anytype, ref: StepRef) !void {
        if (!entry.found_existing) {
            entry.value_ptr.* = .{ .single = ref };
            return;
        }
        switch (entry.value_ptr.*) {
            .single => |first| {
                if (first.step_flat_index == ref.step_flat_index) return;
                const idx = self.shared_lists.items.len;
                try self.shared_lists.append(self.allocator, .empty);
                try self.shared_lists.items[idx].appendSlice(self.allocator, &.{ first, ref });
                entry.value_ptr.* = .{ .multiple = @intCast(idx) };
            },
            .multiple => |idx| {
                const list = &self.shared_lists.items[idx];
                if (list.getLast().step_flat_index != ref.step_flat_index) try list.append(self.allocator, ref);
            },
        }
    }

    fn addQtypes(self: *RequestIndex, qtypes: []const []const u8, ref: StepRef) !void {
        for (qtypes) |qtype_str| {
            const code = packet.rr_types.queryTypeCodeFromString(qtype_str) orelse continue;
            try self.appendMapRef(try self.qtype.getOrPut(self.allocator, code), ref);
        }
    }

    fn addStrings(self: *RequestIndex, map: *StringMap, values: []const []const u8, ref: StepRef, comptime normalize_domain: bool, comptime is_suffix: bool) !void {
        // Reserve for the largest batch, without assuming disjoint keys across steps.
        if (values.len > 1) try map.ensureTotalCapacity(self.allocator, @intCast(values.len));
        if (values.len > 1 and map.count() == 0) {
            // Even duplicate keys in this batch all refer to the same step.
            for (values) |value| {
                const key = try self.indexKey(map, value, normalize_domain, is_suffix);
                const slot = @call(.always_inline, StringMap.getOrPutAssumeCapacityAdapted, .{ map, key, std.hash_map.StringContext{} });
                if (slot.found_existing) continue;
                slot.key_ptr.* = key;
                slot.value_ptr.* = .{ .single = ref };
            }
            return;
        }
        for (values) |value| {
            const key = try self.indexKey(map, value, normalize_domain, is_suffix);
            try self.appendMapRef(try map.getOrPut(self.allocator, key), ref);
        }
    }

    inline fn indexKey(self: *RequestIndex, map: *StringMap, value: []const u8, comptime normalize_domain: bool, comptime is_suffix: bool) ![]const u8 {
        if (!normalize_domain) return value;
        const key = try request_match.lowerDomainKey(self.allocator, &self.owned_keys, map, request_match.trimDomainTrailingDot(value));
        if (is_suffix) {
            const len: u16 = @intCast(@min(key.len, std.math.maxInt(u16)));
            self.min_suffix_len = @min(self.min_suffix_len, len);
            self.max_suffix_len = @max(self.max_suffix_len, len);
            if (key.len > 0 and key[0] == '.') {
                self.has_dotted_suffix = true;
            } else {
                self.has_bare_suffix = true;
            }
        } else if (key.len <= packet.name.MAX_PRESENTATION_BYTES) {
            self.full_lengths.set(key.len & 255);
        }
        return key;
    }
};

pub fn CandidateList(comptime max_lists: usize) type {
    return struct {
        const Self = @This();
        lists: [max_lists][]const StepRef = undefined,
        count: if (max_lists <= 255) u8 else usize = 0,
        order: enum { unchecked, disjoint, merge } = .unchecked,

        /// Reserves the final slot so activating mark_fallback mid-evaluation never overflows.
        pub fn tryAdd(self: *Self, refs: []const StepRef) bool {
            if (refs.len == 0) return true;
            if (self.count + 1 >= max_lists) return false;
            self.order = .unchecked;
            self.lists[self.count] = refs;
            self.count += 1;
            return true;
        }

        pub fn addMarkFallback(self: *Self, refs: []const StepRef, after_rule_index: ?u32) void {
            if (refs.len == 0) return;
            const tail = if (after_rule_index) |idx| sliceAfterRule(refs, idx) else refs;
            if (tail.len == 0) return;
            std.debug.assert(self.count < max_lists);
            self.order = .unchecked;
            self.lists[self.count] = tail;
            self.count += 1;
        }

        pub fn next(self: *Self) ?StepRef {
            if (self.count == 0) return null;
            if (self.count == 1) {
                const list = self.lists[0];
                if (list.len == 1) self.count = 0 else self.lists[0] = list[1..];
                return list[0];
            }
            return self.nextMerged();
        }

        // Ordered ranges need one boundary check per list instead of a scan per step.
        fn prepareMerge(self: *Self) void {
            const lists = self.lists[0..self.count];
            for (lists[1..], lists[0 .. lists.len - 1]) |list, prev| {
                if (prev[prev.len - 1].step_flat_index >= list[0].step_flat_index) {
                    self.order = .merge;
                    return;
                }
            }
            std.mem.reverse([]const StepRef, lists);
            self.order = .disjoint;
        }

        noinline fn nextMerged(self: *Self) StepRef {
            if (self.order == .unchecked) self.prepareMerge();
            if (self.order == .disjoint) {
                const i = self.count - 1;
                const list = self.lists[i];
                if (list.len == 1) self.count = i else self.lists[i] = list[1..];
                return list[0];
            }
            var selected = self.lists[0][0];
            var min_idx: usize = 0;
            var has_dup = false;
            for (self.lists[1..self.count], 1..) |list, idx| {
                const head = list[0];
                if (head.step_flat_index < selected.step_flat_index) {
                    selected = head;
                    min_idx = idx;
                    has_dup = false;
                } else if (head.step_flat_index == selected.step_flat_index) {
                    if (selected.proven_node == NO_PROVEN) selected.proven_node = head.proven_node;
                    has_dup = true;
                }
            }
            if (!has_dup) {
                const list = self.lists[min_idx];
                if (list.len == 1) {
                    self.remove(min_idx);
                } else {
                    self.lists[min_idx] = list[1..];
                }
                return selected;
            }
            var i: usize = 0;
            while (i < self.count) {
                const list = self.lists[i];
                if (list[0].step_flat_index == selected.step_flat_index) {
                    if (list.len == 1) {
                        self.remove(i);
                        continue;
                    }
                    self.lists[i] = list[1..];
                }
                i += 1;
            }
            return selected;
        }

        fn remove(self: *Self, idx: usize) void {
            self.count -= 1;
            self.lists[idx] = self.lists[self.count];
            self.order = .merge;
        }

        pub fn skipRule(self: *Self, rule_index: u32) void {
            // Trimming prefixes preserves disjoint order, including the reversed traversal order.
            const lists = self.lists[0..self.count];
            self.count = 0;
            for (lists) |list| {
                const tail = sliceAfterRule(list, rule_index);
                if (tail.len == 0) continue;
                self.lists[self.count] = tail;
                self.count += 1;
            }
        }
    };
}

/// Small stack fast-path covering typical multi-label DNS queries.
pub const SmallCandidateSet = CandidateList(16);
/// Full bound for a 255-byte wire name (127 labels * 2 suffix lookups + 6 fixed lists + mark fallback).
pub const CandidateSet = CandidateList(264);

fn compareRule(index: u32, ref: StepRef) std.math.Order {
    return std.math.order(index, ref.rule_index);
}

fn sliceAfterRule(refs: []const StepRef, rule_index: u32) []const StepRef {
    if (refs.len == 0 or refs[0].rule_index > rule_index) return refs;
    if (refs[refs.len - 1].rule_index <= rule_index) return &.{};
    // Dense lists have one step per rule. Verify both sides for gaps or repeated rules.
    const offset = rule_index - refs[0].rule_index;
    if (offset < refs.len - 1 and refs[offset].rule_index <= rule_index and refs[offset + 1].rule_index > rule_index)
        return refs[offset + 1 ..];
    return refs[std.sort.upperBound(StepRef, refs, rule_index, compareRule)..];
}

fn gatePriority(leaf: *const types.RequestMatch) u8 {
    return switch (leaf.*) {
        .qname => |m| if (m.full != null and m.suffix == null) 5 else if (m.suffix != null) 4 else 1,
        .qtype => 3,
        .listener, .mark => 2,
        else => unreachable,
    };
}

fn isFallible(match: *const types.RequestMatch) bool {
    return switch (match.*) {
        .@"and", .@"or" => |children| {
            for (children) |*child| {
                if (isFallible(child)) return true;
            }
            return false;
        },
        .not => |child| isFallible(child),
        .qname => |m| m.regex != null or m.resource != null,
        .time_range => true,
        else => false,
    };
}

pub fn extractGate(match: *const types.RequestMatch) ?*const types.RequestMatch {
    if (match.* == .@"or") return if (pureDomainAlternatives(match)) match else null;
    var fallible = false;
    return prefixGate(match, &fallible);
}

fn indexableDomain(m: types.DomainMatcher) bool {
    if (m.keyword != null or m.prefix != null or m.regex != null or m.resource != null) return false;
    // Linear suffix equality also trims the already trimmed suffix. A single
    // suffix key cannot express both equality and subdomain semantics here.
    if (m.suffix) |values| for (values) |raw| {
        if (raw.len > 2 and std.mem.endsWith(u8, raw, "..")) return false;
    };
    return m.full != null or m.suffix != null;
}

fn pureDomainAlternatives(match: *const types.RequestMatch) bool {
    switch (match.*) {
        .@"or" => |children| {
            if (children.len == 0) return false;
            for (children) |*child| if (!pureDomainAlternatives(child)) return false;
            return true;
        },
        .qname => |m| return indexableDomain(m),
        else => return false,
    }
}

// A miss can exclude the entire step only before the first possible error.
// Nested ANDs share this boundary with their enclosing siblings.
fn prefixGate(match: *const types.RequestMatch, fallible: *bool) ?*const types.RequestMatch {
    switch (match.*) {
        .@"and" => |children| {
            var best: ?*const types.RequestMatch = null;
            for (children) |*child| {
                if (prefixGate(child, fallible)) |candidate| {
                    if (best == null or gatePriority(candidate) > gatePriority(best.?)) best = candidate;
                }
                if (fallible.*) break;
            }
            return best;
        },
        .qtype, .listener, .mark => return match,
        else => {
            fallible.* = isFallible(match);
            if (match.* != .qname) return null;
            const m = match.qname;
            if (m.resource != null and m.full == null and m.suffix == null and m.keyword == null and m.prefix == null and m.regex == null) return match;
            return if (indexableDomain(m)) match else null;
        },
    }
}
