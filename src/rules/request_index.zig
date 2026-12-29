// rules/request_index.zig - compiled request-rule candidate index.

const std = @import("std");
const types = @import("../config/mod.zig").types;
const packet = @import("../wire/dns/mod.zig");
const request_match = @import("request_match.zig");
const predicates_mod = @import("predicates.zig");

pub const NO_PROVEN: u32 = std.math.maxInt(u32);

pub const StepRef = struct {
    rule_index: u32,
    step_flat_index: u32,
    order: u32,
    proven_node: u32 = NO_PROVEN,
};

const RefList = std.ArrayList(StepRef);
const QtypeMap = std.AutoHashMapUnmanaged(u16, RefList);
const StringMap = std.StringHashMapUnmanaged(RefList);

pub const RequestIndex = struct {
    allocator: std.mem.Allocator,
    fallback: RefList = .empty,
    qname_fallback: RefList = .empty,
    qname_resource_fallback: RefList = .empty,
    mark_fallback: RefList = .empty,
    qtype: QtypeMap = .empty,
    listener: StringMap = .empty,
    qname_full: StringMap = .empty,
    qname_suffix: StringMap = .empty,
    has_dotted_suffix: bool = false,
    has_bare_suffix: bool = false,
    owned_keys: std.ArrayList([]u8) = .empty,

    pub fn build(allocator: std.mem.Allocator, rules: []const types.Rule, predicates: *const predicates_mod.Predicates) !RequestIndex {
        var index = RequestIndex{ .allocator = allocator };
        errdefer index.deinit();

        var order: u32 = 0;
        for (rules, 0..) |*rule, rule_idx| {
            const request_rules = rule.request orelse continue;
            const steps_span = predicates.rules[rule_idx].request_steps;
            for (request_rules, 0..) |*request_rule, step_idx| {
                const flat_idx: u32 = steps_span.start + @as(u32, @intCast(step_idx));
                const ref = StepRef{
                    .rule_index = @intCast(rule_idx),
                    .step_flat_index = flat_idx,
                    .order = order,
                };
                order += 1;

                if (extractGate(&request_rule.match, true)) |leaf| {
                    var hit = ref;
                    hit.proven_node = predicates.request_steps.items[flat_idx].gate_node;
                    switch (leaf.*) {
                        .qtype => |qtypes| try index.addQtypes(qtypes, hit),
                        .listener => |listeners| try index.addStrings(&index.listener, listeners, hit, false, false),
                        .mark => try index.mark_fallback.append(allocator, ref),
                        .qname, .@"or" => {
                            if (leaf.* == .qname and leaf.qname.resource != null) {
                                try index.qname_resource_fallback.append(allocator, ref);
                                continue;
                            }
                            try index.qname_fallback.append(allocator, ref);
                            try index.addDomains(leaf, hit);
                        },
                        else => unreachable,
                    }
                } else {
                    try index.fallback.append(allocator, ref);
                }
            }
        }
        return index;
    }

    pub fn deinit(self: *RequestIndex) void {
        deinitMap(self.allocator, &self.qtype);
        deinitMap(self.allocator, &self.listener);
        deinitMap(self.allocator, &self.qname_full);
        deinitMap(self.allocator, &self.qname_suffix);

        for (self.owned_keys.items) |key| self.allocator.free(key);
        self.owned_keys.deinit(self.allocator);
        self.mark_fallback.deinit(self.allocator);
        self.qname_resource_fallback.deinit(self.allocator);
        self.qname_fallback.deinit(self.allocator);
        self.fallback.deinit(self.allocator);
        self.* = .{ .allocator = self.allocator };
    }

    pub fn candidates(self: *const RequestIndex, context: *const request_match.RequestMatchContext, start_index: usize) CandidateSet {
        var set = CandidateSet{};
        const ok = self.populateCandidates(&set, context, start_index);
        std.debug.assert(ok);
        return set;
    }

    /// Populates `set` in-place. Returns false only if `set` is too small for the matched lists.
    pub fn populateCandidates(self: *const RequestIndex, set: anytype, context: *const request_match.RequestMatchContext, start_index: usize) bool {
        if (!set.tryAdd(self.fallback.items)) return false;

        if (self.qtype.count() != 0) if (context.query_type) |qt| {
            if (self.qtype.get(qt)) |refs| {
                if (!set.tryAdd(refs.items)) return false;
            }
        };
        if (self.listener.count() != 0) if (context.listener_name) |listener_name| {
            if (self.listener.get(listener_name)) |refs| {
                if (!set.tryAdd(refs.items)) return false;
            }
        };
        if (self.qname_fallback.items.len != 0) {
            if (context.query_domain_lower) |domain| {
                const normalized = request_match.trimDomainTrailingDot(domain);
                // Unbounded inputs cannot use the DNS suffix list bound or prove a normalized hit.
                if (normalized.len > packet.name.MAX_TEXT_BYTES or
                    (normalized.len > 1 and normalized[normalized.len - 1] == '.'))
                {
                    if (!set.tryAdd(self.qname_fallback.items)) return false;
                } else {
                    const saved_count = set.count;
                    if (self.qname_full.count() != 0) {
                        if (self.qname_full.get(normalized)) |refs| {
                            if (!set.tryAdd(refs.items)) return false;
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
        }
        if (context.query_domain != null or context.query_domain_lower != null) {
            if (!set.tryAdd(self.qname_resource_fallback.items)) return false;
        }
        if (self.mark_fallback.items.len != 0) if (context.marks) |marks| {
            if (marks.count() != 0) set.addMarkFallback(self.mark_fallback.items, null);
        };
        if (start_index != 0) set.skipRule(@intCast(start_index - 1));
        return true;
    }

    pub fn activateMarkFallback(self: *const RequestIndex, set: anytype, after_rule_index: u32) void {
        if (self.mark_fallback.items.len == 0 or set.has_mark_fallback) return;
        set.addMarkFallback(self.mark_fallback.items, after_rule_index);
    }

    const SuffixStatus = enum { ok, overflow, invalid_dots };

    fn addSuffixCandidates(self: *const RequestIndex, set: anytype, domain: []const u8) SuffixStatus {
        if (self.has_bare_suffix) {
            if (self.qname_suffix.get(domain)) |refs| {
                if (!set.tryAdd(refs.items)) return .overflow;
            }
        }
        var prev_dot = false;
        for (domain, 0..) |ch, idx| {
            if (ch != '.') {
                prev_dot = false;
                continue;
            }
            if (prev_dot) return .invalid_dots;
            prev_dot = true;
            if (self.has_dotted_suffix) {
                if (self.qname_suffix.get(domain[idx..])) |refs| {
                    if (!set.tryAdd(refs.items)) return .overflow;
                }
            }
            if (self.has_bare_suffix and idx + 1 < domain.len) {
                if (self.qname_suffix.get(domain[idx + 1 ..])) |refs| {
                    if (!set.tryAdd(refs.items)) return .overflow;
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

    fn addQtypes(self: *RequestIndex, qtypes: []const []const u8, ref: StepRef) !void {
        for (qtypes) |qtype_str| {
            const code = packet.rr_types.queryTypeCodeFromString(qtype_str) orelse continue;
            try appendMapRef(self.allocator, &self.qtype, code, ref);
        }
    }

    fn addStrings(self: *RequestIndex, map: *StringMap, values: []const []const u8, ref: StepRef, comptime normalize_domain: bool, comptime is_suffix: bool) !void {
        for (values) |value| {
            const key = if (normalize_domain) try self.domainKey(map, value) else value;
            if (is_suffix) {
                if (key.len > 0 and key[0] == '.') {
                    self.has_dotted_suffix = true;
                } else {
                    self.has_bare_suffix = true;
                }
            }
            try appendMapRef(self.allocator, map, key, ref);
        }
    }

    fn domainKey(self: *RequestIndex, map: *const StringMap, value: []const u8) ![]const u8 {
        const trimmed = request_match.trimDomainTrailingDot(value);
        // Lowercase keys can borrow configuration storage for the index lifetime.
        for (trimmed) |ch| {
            if (std.ascii.isUpper(ch)) break;
        } else return trimmed;

        var buf: [packet.name.MAX_WIRE_BYTES]u8 = undefined;
        const owned = if (trimmed.len <= buf.len) blk: {
            const lower = std.ascii.lowerString(&buf, trimmed);
            if (map.getKey(lower)) |key| return key;
            break :blk try self.allocator.dupe(u8, lower);
        } else try std.ascii.allocLowerString(self.allocator, trimmed);
        errdefer self.allocator.free(owned);
        try self.owned_keys.append(self.allocator, owned);
        return owned;
    }
};

pub fn CandidateList(comptime max_lists: usize) type {
    return struct {
        const Self = @This();
        lists: [max_lists][]const StepRef = undefined,
        count: usize = 0,
        has_mark_fallback: bool = false,

        /// Reserves the final slot so activating mark_fallback mid-evaluation never overflows.
        pub fn tryAdd(self: *Self, refs: []const StepRef) bool {
            if (refs.len == 0) return true;
            if (self.count + 1 >= max_lists) return false;
            self.lists[self.count] = refs;
            self.count += 1;
            return true;
        }

        pub fn addMarkFallback(self: *Self, refs: []const StepRef, after_rule_index: ?u32) void {
            if (self.has_mark_fallback or refs.len == 0) return;
            const tail = if (after_rule_index) |idx| sliceAfterRule(refs, idx) else refs;
            self.has_mark_fallback = true;
            if (tail.len == 0) return;
            std.debug.assert(self.count < max_lists);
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
            var selected = self.lists[0][0];
            var min_idx: usize = 0;
            var has_dup = false;
            for (self.lists[1..self.count], 1..) |list, idx| {
                const head = list[0];
                if (head.order < selected.order) {
                    selected = head;
                    min_idx = idx;
                    has_dup = false;
                } else if (head.order == selected.order) {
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
                if (list[0].order == selected.order) {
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
        }

        pub fn skipRule(self: *Self, rule_index: u32) void {
            var i: usize = 0;
            while (i < self.count) {
                const list = self.lists[i];
                if (list[0].rule_index <= rule_index) {
                    if (list[list.len - 1].rule_index <= rule_index) {
                        self.remove(i);
                        continue;
                    }
                    self.lists[i] = list[std.sort.upperBound(StepRef, list, rule_index, compareRule)..];
                }
                i += 1;
            }
        }
    };
}

/// Small stack fast-path (264 bytes) covering typical multi-label DNS queries.
pub const SmallCandidateSet = CandidateList(16);
/// Full bound for a 253-byte DNS name (127 labels * 2 suffix lookups + 6 fixed lists + mark fallback).
pub const CandidateSet = CandidateList(264);

fn compareRule(index: u32, ref: StepRef) std.math.Order {
    return std.math.order(index, ref.rule_index);
}

fn sliceAfterRule(refs: []const StepRef, rule_index: u32) []const StepRef {
    if (refs.len == 0 or refs[refs.len - 1].rule_index <= rule_index) return &.{};
    if (refs[0].rule_index > rule_index) return refs;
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

pub fn extractGate(match: *const types.RequestMatch, root: bool) ?*const types.RequestMatch {
    return extractGateWithErrorGuard(match, root, false);
}

fn extractGateWithErrorGuard(match: *const types.RequestMatch, root: bool, has_preceding_fallible: bool) ?*const types.RequestMatch {
    switch (match.*) {
        .qtype, .listener, .mark => return match,
        .qname => |m| {
            if (m.keyword != null or m.prefix != null or m.regex != null) return null;
            if (m.resource != null) return if (m.full == null and m.suffix == null) match else null;
            // Only suppress mixed full+suffix AND gates when an earlier sibling can error.
            if (!root and has_preceding_fallible and m.full != null and m.suffix != null) return null;
            return if (m.full != null or m.suffix != null) match else null;
        },
        .@"or" => |children| {
            if (!root or children.len == 0) return null;
            for (children) |*child| {
                if (child.* != .qname and child.* != .@"or") return null;
                if (child.* == .qname and child.qname.resource != null) return null;
                if (extractGateWithErrorGuard(child, true, false) == null) return null;
            }
            return match;
        },
        .@"and" => |conditions| {
            var best: ?*const types.RequestMatch = null;
            var seen_fallible = has_preceding_fallible;
            for (conditions) |*condition| {
                const candidate = extractGateWithErrorGuard(condition, false, seen_fallible);
                if (isFallible(condition)) seen_fallible = true;
                if (candidate) |cand| {
                    if (best == null or gatePriority(cand) > gatePriority(best.?)) best = cand;
                }
            }
            return best;
        },
        else => return null,
    }
}

fn appendMapRef(allocator: std.mem.Allocator, map: anytype, key: anytype, ref: StepRef) !void {
    const entry = try map.getOrPut(allocator, key);
    if (!entry.found_existing) {
        entry.value_ptr.* = .empty;
        // Most keys select a single step. Publish an empty list before any fallible allocation.
        try entry.value_ptr.ensureTotalCapacityPrecise(allocator, 1);
    } else if (entry.value_ptr.getLast().order == ref.order) return;
    try entry.value_ptr.append(allocator, ref);
}

fn deinitMap(allocator: std.mem.Allocator, map: anytype) void {
    var lists = map.valueIterator();
    while (lists.next()) |list| list.deinit(allocator);
    map.deinit(allocator);
}
