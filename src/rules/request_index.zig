// rules/request_index.zig - compiled request-rule candidate index.

const std = @import("std");
const types = @import("../config/mod.zig").types;
const packet = @import("../wire/dns/mod.zig");
const request_match = @import("request_match.zig");

pub const StepRef = struct {
    rule_index: usize,
    step_index: usize,
    order: usize,
};

const RefList = std.ArrayList(StepRef);
const QtypeMap = std.AutoHashMapUnmanaged(u16, RefList);
const StringMap = std.StringHashMapUnmanaged(RefList);

const Gate = union(enum) {
    qtype: []const []const u8,
    listener: []const []const u8,
    qname_full: []const []const u8,
    qname_suffix: []const []const u8,
    qname_resource,
};

pub const RequestIndex = struct {
    allocator: std.mem.Allocator,
    fallback: RefList = .empty,
    qname_fallback: RefList = .empty,
    qname_suffix_fallback: RefList = .empty,
    qname_resource_fallback: RefList = .empty,
    qtype: QtypeMap = .empty,
    listener: StringMap = .empty,
    qname_full: StringMap = .empty,
    qname_suffix: StringMap = .empty,
    owned_keys: std.ArrayList([]u8) = .empty,

    pub fn build(allocator: std.mem.Allocator, rules: []const types.Rule) !RequestIndex {
        var index = RequestIndex{ .allocator = allocator };
        errdefer index.deinit();

        var order: usize = 0;
        for (rules, 0..) |*rule, rule_idx| {
            const request_rules = rule.request orelse continue;
            for (request_rules, 0..) |*request_rule, step_idx| {
                const ref = StepRef{ .rule_index = rule_idx, .step_index = step_idx, .order = order };
                order += 1;

                if (extractGate(&request_rule.match)) |gate| {
                    switch (gate) {
                        .qtype => |qtypes| try index.addQtypes(qtypes, ref),
                        .listener => |listeners| try index.addStrings(&index.listener, listeners, ref, false),
                        .qname_full => |domains| {
                            try index.qname_fallback.append(allocator, ref);
                            try index.addStrings(&index.qname_full, domains, ref, true);
                        },
                        .qname_suffix => |suffixes| {
                            try index.qname_suffix_fallback.append(allocator, ref);
                            try index.addStrings(&index.qname_suffix, suffixes, ref, true);
                        },
                        .qname_resource => try index.qname_resource_fallback.append(allocator, ref),
                    }
                } else {
                    try index.fallback.append(allocator, ref);
                }
            }
        }
        return index;
    }

    pub fn deinit(self: *RequestIndex) void {
        var qtype_it = self.qtype.iterator();
        while (qtype_it.next()) |entry| entry.value_ptr.deinit(self.allocator);
        self.qtype.deinit(self.allocator);

        var listener_it = self.listener.iterator();
        while (listener_it.next()) |entry| entry.value_ptr.deinit(self.allocator);
        self.listener.deinit(self.allocator);

        var qname_it = self.qname_full.iterator();
        while (qname_it.next()) |entry| entry.value_ptr.deinit(self.allocator);
        self.qname_full.deinit(self.allocator);

        var qname_suffix_it = self.qname_suffix.iterator();
        while (qname_suffix_it.next()) |entry| entry.value_ptr.deinit(self.allocator);
        self.qname_suffix.deinit(self.allocator);

        for (self.owned_keys.items) |key| self.allocator.free(key);
        self.owned_keys.deinit(self.allocator);
        self.qname_resource_fallback.deinit(self.allocator);
        self.qname_suffix_fallback.deinit(self.allocator);
        self.qname_fallback.deinit(self.allocator);
        self.fallback.deinit(self.allocator);
        self.* = .{ .allocator = self.allocator };
    }

    pub fn candidates(self: *const RequestIndex, context: *const request_match.RequestMatchContext, start_index: usize) CandidateSet {
        var set = CandidateSet{};
        set.add(self.fallback.items);

        if (context.query_type) |qt| {
            if (self.qtype.get(qt)) |refs| set.add(refs.items);
        }
        if (context.listener_name) |listener_name| {
            if (self.listener.get(listener_name)) |refs| set.add(refs.items);
        }
        if (context.query_domain_lower) |domain| {
            const normalized = trimDomainTrailingDot(domain);
            if (self.qname_full.get(normalized)) |refs| set.add(refs.items);
            self.addSuffixCandidates(&set, normalized);
        } else if (context.query_domain != null) {
            set.add(self.qname_fallback.items);
            set.add(self.qname_suffix_fallback.items);
        }
        if (context.query_domain != null or context.query_domain_lower != null) {
            set.add(self.qname_resource_fallback.items);
        }
        set.skipBeforeRule(start_index);
        return set;
    }

    fn addSuffixCandidates(self: *const RequestIndex, set: *CandidateSet, domain: []const u8) void {
        if (self.qname_suffix.get(domain)) |refs| set.add(refs.items);

        for (domain, 0..) |ch, idx| {
            if (ch != '.') continue;
            if (self.qname_suffix.get(domain[idx..])) |refs| set.add(refs.items);
            if (idx + 1 < domain.len) {
                if (self.qname_suffix.get(domain[idx + 1 ..])) |refs| set.add(refs.items);
            }
        }
    }

    fn addQtypes(self: *RequestIndex, qtypes: []const []const u8, ref: StepRef) !void {
        for (qtypes) |qtype_str| {
            const code = packet.rr_types.queryTypeCodeFromString(qtype_str) orelse continue;
            try appendMapRef(u16, QtypeMap, self.allocator, &self.qtype, code, ref);
        }
    }

    fn addStrings(self: *RequestIndex, map: *StringMap, values: []const []const u8, ref: StepRef, comptime normalize_domain: bool) !void {
        for (values) |value| {
            if (normalize_domain) {
                const trimmed = trimDomainTrailingDot(value);
                var stack_buf: [packet.name.MAX_WIRE_BYTES]u8 = undefined;
                if (trimmed.len <= stack_buf.len) {
                    const lower = std.ascii.lowerString(stack_buf[0..trimmed.len], trimmed);
                    if (map.getPtr(lower)) |list| {
                        try list.append(self.allocator, ref);
                        continue;
                    }
                }
                const key = try self.ownedNormalizedDomain(trimmed);
                try appendMapRef([]const u8, StringMap, self.allocator, map, key, ref);
            } else {
                try appendMapRef([]const u8, StringMap, self.allocator, map, value, ref);
            }
        }
    }

    fn ownedNormalizedDomain(self: *RequestIndex, trimmed: []const u8) ![]u8 {
        const owned = try self.allocator.alloc(u8, trimmed.len);
        errdefer self.allocator.free(owned);
        for (trimmed, 0..) |ch, idx| owned[idx] = std.ascii.toLower(ch);
        try self.owned_keys.append(self.allocator, owned);
        return owned;
    }
};

pub const CandidateSet = struct {
    // Upper bound for a single 253-byte DNS name: 127 labels * 2 suffix lookups + 6 fixed lists.
    const MAX_LISTS = 260;

    // add initializes each slot before publishing it through count.
    lists: [MAX_LISTS][]const StepRef = undefined,
    positions: [MAX_LISTS]usize = undefined,
    count: usize = 0,

    fn add(self: *CandidateSet, refs: []const StepRef) void {
        if (refs.len == 0) return;
        std.debug.assert(self.count < MAX_LISTS);
        self.lists[self.count] = refs;
        self.positions[self.count] = 0;
        self.count += 1;
    }

    pub fn next(self: *CandidateSet) ?StepRef {
        var best: ?StepRef = null;
        for (0..self.count) |idx| {
            const pos = self.positions[idx];
            if (pos >= self.lists[idx].len) continue;
            const ref = self.lists[idx][pos];
            if (best == null or ref.order < best.?.order) best = ref;
        }

        const selected = best orelse return null;
        for (0..self.count) |idx| {
            while (self.positions[idx] < self.lists[idx].len and self.lists[idx][self.positions[idx]].order == selected.order) {
                self.positions[idx] += 1;
            }
        }
        return selected;
    }

    pub fn skipRule(self: *CandidateSet, rule_index: usize) void {
        for (0..self.count) |idx| {
            while (self.positions[idx] < self.lists[idx].len and self.lists[idx][self.positions[idx]].rule_index <= rule_index) {
                self.positions[idx] += 1;
            }
        }
    }

    fn skipBeforeRule(self: *CandidateSet, start_index: usize) void {
        for (0..self.count) |idx| {
            while (self.positions[idx] < self.lists[idx].len and self.lists[idx][self.positions[idx]].rule_index < start_index) {
                self.positions[idx] += 1;
            }
        }
    }
};

fn gatePriority(gate: Gate) u8 {
    return switch (gate) {
        .qname_full => 5,
        .qname_suffix => 4,
        .qtype => 3,
        .listener => 2,
        .qname_resource => 1,
    };
}

fn extractGate(match: *const types.RequestMatch) ?Gate {
    return switch (match.*) {
        .qtype => |qtypes| .{ .qtype = qtypes },
        .listener => |listeners| .{ .listener = listeners },
        .qname => |matcher| qnameGate(matcher),
        .@"and" => |conditions| blk: {
            var best: ?Gate = null;
            for (conditions) |*condition| {
                const candidate = extractGate(condition) orelse continue;
                if (best == null or gatePriority(candidate) > gatePriority(best.?)) {
                    best = candidate;
                }
            }
            break :blk best;
        },
        else => null,
    };
}

fn isExactFullOnly(matcher: types.DomainMatcher) bool {
    return matcher.full != null and
        matcher.keyword == null and
        matcher.suffix == null and
        matcher.prefix == null and
        matcher.regex == null and
        matcher.resource == null;
}

fn qnameGate(matcher: types.DomainMatcher) ?Gate {
    if (isExactFullOnly(matcher)) return .{ .qname_full = matcher.full.? };
    if (matcher.full == null and
        matcher.keyword == null and
        matcher.suffix != null and
        matcher.prefix == null and
        matcher.regex == null and
        matcher.resource == null)
    {
        return .{ .qname_suffix = matcher.suffix.? };
    }
    if (matcher.full == null and
        matcher.keyword == null and
        matcher.suffix == null and
        matcher.prefix == null and
        matcher.regex == null and
        matcher.resource != null)
    {
        return .qname_resource;
    }
    return null;
}

fn appendMapRef(comptime Key: type, comptime Map: type, allocator: std.mem.Allocator, map: *Map, key: Key, ref: StepRef) !void {
    if (map.getPtr(key)) |list| {
        try list.append(allocator, ref);
        return;
    }

    var list = RefList.empty;
    errdefer list.deinit(allocator);
    try list.append(allocator, ref);
    try map.put(allocator, key, list);
}

fn trimDomainTrailingDot(domain: []const u8) []const u8 {
    if (domain.len > 1 and domain[domain.len - 1] == '.') return domain[0 .. domain.len - 1];
    return domain;
}
