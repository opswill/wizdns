// Compiles and owns immutable rule IR and predicates for the RuleEngine lifetime.

const std = @import("std");
const types = @import("../config/mod.zig").types;
const pcre2 = @import("../platform/mod.zig").bindings.regex;

const ipset = @import("../resources/index/ipset_builder.zig");
const Prefix = @import("../wire/ip_prefix.zig").IpPrefix;
const Split = @import("../resources/types.zig").SplitAddrRanges;
const packet = @import("../wire/dns/mod.zig");
const request_match = @import("request_match.zig");
const time_match = @import("request_time_match.zig");
const request_index = @import("request_index.zig");
const ResourceManager = @import("../resources/manager.zig").ResourceManager;
const Resource = @import("../resources/types.zig").Resource;
const dns_match = @import("dns_match.zig");

pub const Span = struct {
    start: u32 = 0,
    len: u32 = 0,

    pub fn slice(self: Span, items: anytype) @TypeOf(items) {
        return items[self.start..][0..self.len];
    }
};

pub const Scratch = struct {
    state: ?pcre2.MatchScratch = null,

    pub fn deinit(self: *Scratch) void {
        if (self.state) |*state| state.deinit();
    }
};

pub const TypeSet = struct {
    mask: u64 = 0,
    extra: []const u16 = &.{},

    pub fn matches(self: TypeSet, code: u16) bool {
        if (code < 64) return (self.mask & (@as(u64, 1) << @intCast(code))) != 0;
        return std.mem.findScalar(u16, self.extra, code) != null;
    }
};

pub const DomainSet = struct {
    map: std.StringHashMapUnmanaged(void) = .empty,
    has_dotted: bool = false,
    has_bare: bool = false,

    pub fn containsFull(self: *const DomainSet, domain_lower: []const u8) bool {
        return self.map.contains(domain_lower);
    }

    pub fn containsSuffix(self: *const DomainSet, domain_lower: []const u8) bool {
        if (self.has_bare and self.map.contains(domain_lower)) return true;
        for (domain_lower, 0..) |ch, i| {
            if (ch != '.' or !packet.name.isBoundary(domain_lower, i)) continue;
            if (self.has_dotted and self.map.contains(domain_lower[i..])) return true;
            if (self.has_bare and i + 1 < domain_lower.len and self.map.contains(domain_lower[i + 1 ..])) return true;
        }
        return false;
    }
};

pub const CompiledDomainMatcher = struct {
    full_raw: ?[]const []const u8 = null,
    full_set: ?*const DomainSet = null,
    keyword: ?[]const []const u8 = null,
    suffix_raw: ?[]const []const u8 = null,
    suffix_set: ?*const DomainSet = null,
    prefix: ?[]const []const u8 = null,
    regex_codes: ?[]const Pattern = null,
    resource_names: ?[]const []const u8 = null,
    bound_resources: ?[]const ?*Resource = null,
};

pub const CompiledAddrMatcher = struct {
    raw_addrs: ?[]const Prefix = null,
    split_ranges: ?Split = null,
    resource_names: ?[]const []const u8 = null,
    bound_resources: ?[]const ?*Resource = null,
};

pub const CompiledTextMatcher = struct {
    full: ?[]const []const u8 = null,
    keyword: ?[]const []const u8 = null,
    regex_codes: ?[]const Pattern = null,
};

pub const CompiledRdataMatcher = struct {
    addr: ?CompiledAddrMatcher = null,
    domain: ?CompiledDomainMatcher = null,
    text: ?CompiledTextMatcher = null,
};

pub const CompiledRRMatch = struct {
    types: ?TypeSet = null,
    name: ?CompiledDomainMatcher = null,
    rdata: ?CompiledRdataMatcher = null,
};

pub const CompiledMark = struct {
    name: []const u8,
    hash_code: u32,

    fn init(name: []const u8) CompiledMark {
        return .{ .name = name, .hash_code = std.array_hash_map.hashString(name) };
    }

    // Match the string map's hash and equality, including marks supplied by response actions.
    pub const Lookup = struct {
        pub fn hash(_: Lookup, mark: *const CompiledMark) u32 {
            return mark.hash_code;
        }

        pub fn eql(_: Lookup, mark: *const CompiledMark, key: []const u8, _: usize) bool {
            return std.mem.eql(u8, mark.name, key);
        }
    };
};

pub const CompiledRequestMatch = union(enum) {
    @"and": Span,
    @"or": Span,
    not: u32,
    rcode: dns_match.Rcodes,
    flags: types.RequestFlags,
    listener: []const []const u8,
    mark: CompiledMark,
    qname: u32,
    qtype: TypeSet,
    source_addr: u32,
    exists: types.RequestExistsMatch,
    edns: types.EdnsValueMatch,
    time_range: Span,
};

pub const CompiledResponseMatch = union(enum) {
    @"and": Span,
    @"or": Span,
    not: u32,
    rcode: dns_match.Rcodes,
    flags: types.ResponseFlags,
    exists: types.ResponseExistsMatch,
    answer: u32,
    authority: u32,
    additional: u32,
};

pub const CompiledAction = union(enum) {
    @"continue": ?CompiledMark,
    forward: struct { upstream: []const u8, target_index: u32 },
    reject_drop: void,
    reject_rcode: struct { token: []const u8, code: ?u8 },
    reject_invalid: void,
    reply: struct { action: *const types.ReplyAction, code: ?u8, bound_resource: ?*Resource },
    modify: struct { packet_action: ?*const types.ModifyAction, cache: ?bool, ecs: ?packet.edns.EcsOption, has_following_modify: bool },
    accept: void,
};

pub const CompiledRequestStep = struct {
    step_index: u32,
    root_node: u32,
    actions: Span,
};

pub const CompiledResponseStep = struct {
    root_node: u32,
    actions: Span,
};

pub const CompiledRule = struct {
    name: []const u8,
    response_steps: Span = .{},
};

const Pattern = struct {
    code: *pcre2.pcre2_code,
    prefix: []const u8,

    // Only plain anchored DNS literals qualify. PCRE2 still decides every possible hit.
    fn domainPrefix(pattern: []const u8) []const u8 {
        if (pattern.len < 3 or pattern[0] != '^' or pattern[pattern.len - 1] != '$') return "";
        const body = pattern[1 .. pattern.len - 1];
        var end = body.len;
        var i: usize = 0;
        while (i < body.len) {
            const ch = body[i];
            if (std.ascii.isAlphanumeric(ch) or ch == '-' or ch == '_') {
                i += 1;
                continue;
            }
            end = @min(end, i);
            if (std.mem.startsWith(u8, body[i..], "\\.")) {
                i += 2;
            } else if (std.mem.startsWith(u8, body[i..], "[.]")) {
                i += 3;
            } else return "";
        }
        return body[0..end];
    }
};

pub const PatternSet = struct {
    owned_batches: std.ArrayList([]Pattern) = .empty,
    entries: std.StringHashMapUnmanaged(*pcre2.pcre2_code) = .empty,

    fn add(self: *PatternSet, allocator: std.mem.Allocator, patterns: []const []const u8, comptime compile: anytype) ![]const Pattern {
        if (patterns.len == 0) return &.{};
        const codes = try allocator.alloc(Pattern, patterns.len);
        errdefer allocator.free(codes);
        for (patterns, codes) |pattern, *slot| {
            slot.prefix = if (comptime compile == pcre2.compileDomainCode) Pattern.domainPrefix(pattern) else "";
            if (self.entries.get(pattern)) |code| {
                slot.code = code;
                continue;
            }
            var diagnostic: pcre2.CompileDiagnostic = .{};
            const code = try compile(pattern, &diagnostic);
            errdefer pcre2.pcre2_code_free_8(code);
            try self.entries.put(allocator, pattern, code);
            slot.code = code;
        }
        try self.owned_batches.append(allocator, codes);
        return codes;
    }

    fn deinit(self: *PatternSet, allocator: std.mem.Allocator) void {
        for (self.owned_batches.items) |batch| allocator.free(batch);
        self.owned_batches.deinit(allocator);
        var it = self.entries.valueIterator();
        while (it.next()) |code| pcre2.pcre2_code_free_8(code.*);
        self.entries.deinit(allocator);
    }

    pub fn matchCodes(codes: []const Pattern, subject: []const u8, scratch: *Scratch) !bool {
        for (codes) |pattern| {
            if (pattern.prefix.len != 0 and !std.ascii.startsWithIgnoreCase(subject, pattern.prefix)) continue;
            if (scratch.state == null) scratch.state = try pcre2.MatchScratch.init();
            if (try scratch.state.?.match(pattern.code, subject)) return true;
        }
        return false;
    }
};

pub const Predicates = struct {
    allocator: std.mem.Allocator,
    manager: ?*ResourceManager,
    rules: []CompiledRule = &.{},
    request_steps: std.ArrayList(CompiledRequestStep) = .empty,
    response_steps: std.ArrayList(CompiledResponseStep) = .empty,
    actions: std.ArrayList(CompiledAction) = .empty,
    time_transitions: std.ArrayList(time_match.Transition) = .empty,
    child_indices: std.ArrayList(u32) = .empty,
    request_nodes: std.ArrayList(CompiledRequestMatch) = .empty,
    response_nodes: std.ArrayList(CompiledResponseMatch) = .empty,
    domain_matchers: std.ArrayList(CompiledDomainMatcher) = .empty,
    addr_matchers: std.ArrayList(CompiledAddrMatcher) = .empty,
    rr_matchers: std.ArrayList(CompiledRRMatch) = .empty,
    forward_targets: std.ArrayList([]const u8) = .empty,
    owned_domain_sets: std.ArrayList(*DomainSet) = .empty,
    owned_strings: std.ArrayList([]u8) = .empty,
    owned_splits: std.ArrayList(Split) = .empty,
    owned_types: std.ArrayList([]u16) = .empty,
    owned_bindings: std.ArrayList([]?*Resource) = .empty,
    owned_ecs: std.ArrayList([]const u8) = .empty,
    domain: PatternSet = .{},
    text: PatternSet = .{},

    pub fn build(allocator: std.mem.Allocator, rules: []const types.Rule, manager: ?*ResourceManager, index: *request_index.RequestIndex) !Predicates {
        var store = Predicates{
            .allocator = allocator,
            .manager = if (manager != null and manager.?.frozen.load(.acquire)) manager else null,
        };
        errdefer store.deinit();
        var targets: std.StringHashMapUnmanaged(u32) = .empty;
        defer targets.deinit(allocator);

        if (rules.len > 0) {
            store.rules = try allocator.alloc(CompiledRule, rules.len);
            for (store.rules, rules) |*compiled, rule| {
                compiled.* = .{ .name = rule.name };
            }
        }

        var qtype_only = true;
        for (rules, 0..) |*rule, idx| {
            if (rule.request) |request_rules| {
                try store.request_steps.ensureUnusedCapacity(allocator, request_rules.len);
                for (request_rules, 0..) |*step, step_idx| {
                    const gate = request_index.extractGate(&step.match);
                    if (gate == null or gate.?.* != .qtype) qtype_only = false;
                    var gate_node: u32 = request_index.NO_PROVEN;
                    const root_node = try store.compileRequestMatch(&step.match, gate, false, &gate_node);
                    const actions = try store.compileActions(&targets, step.actions);
                    try index.addStep(gate, @intCast(idx), @intCast(store.request_steps.items.len), gate_node);
                    store.request_steps.appendAssumeCapacity(.{
                        .step_index = @intCast(step_idx),
                        .root_node = root_node,
                        .actions = actions,
                    });
                }
            }
            if (rule.response) |response_rules| {
                const start: u32 = @intCast(store.response_steps.items.len);
                try store.response_steps.ensureUnusedCapacity(allocator, response_rules.len);
                for (response_rules) |*step| {
                    const root_node = try store.compileResponseMatch(&step.match);
                    const actions = try store.compileActions(&targets, step.actions);
                    store.response_steps.appendAssumeCapacity(.{
                        .root_node = root_node,
                        .actions = actions,
                    });
                }
                store.rules[idx].response_steps = .{ .start = start, .len = @intCast(response_rules.len) };
            }
        }
        index.finish(store.request_steps.items.len, qtype_only);
        return store;
    }

    pub fn deinit(self: *Predicates) void {
        self.request_steps.deinit(self.allocator);
        self.response_steps.deinit(self.allocator);
        self.actions.deinit(self.allocator);
        self.time_transitions.deinit(self.allocator);
        self.child_indices.deinit(self.allocator);
        for (self.owned_domain_sets.items) |set| {
            set.map.deinit(self.allocator);
            self.allocator.destroy(set);
        }
        self.owned_domain_sets.deinit(self.allocator);
        for (self.owned_strings.items) |s| self.allocator.free(s);
        self.owned_strings.deinit(self.allocator);
        for (self.owned_splits.items) |split| {
            self.allocator.free(split.v4);
            self.allocator.free(split.v6);
        }
        self.owned_splits.deinit(self.allocator);
        for (self.owned_types.items) |list| self.allocator.free(list);
        self.owned_types.deinit(self.allocator);
        for (self.owned_bindings.items) |list| self.allocator.free(list);
        self.owned_bindings.deinit(self.allocator);
        for (self.owned_ecs.items) |bytes| self.allocator.free(bytes);
        self.owned_ecs.deinit(self.allocator);
        self.request_nodes.deinit(self.allocator);
        self.response_nodes.deinit(self.allocator);
        self.domain_matchers.deinit(self.allocator);
        self.addr_matchers.deinit(self.allocator);
        self.rr_matchers.deinit(self.allocator);
        self.forward_targets.deinit(self.allocator);
        if (self.rules.len > 0) self.allocator.free(self.rules);
        self.domain.deinit(self.allocator);
        self.text.deinit(self.allocator);
        self.* = .{ .allocator = self.allocator, .manager = null };
    }

    fn compileActions(self: *Predicates, targets: *std.StringHashMapUnmanaged(u32), actions: []const types.Action) !Span {
        if (actions.len == 0) return .{};
        const start: u32 = @intCast(self.actions.items.len);
        try self.actions.ensureUnusedCapacity(self.allocator, actions.len);
        var last_packet_edit: ?usize = null;
        for (actions) |*action| {
            const compiled: CompiledAction = switch (action.*) {
                .@"continue" => |cont| .{ .@"continue" = if (cont.mark) |mark| CompiledMark.init(mark) else null },
                .forward => |fwd| blk: {
                    const entry = try targets.getOrPut(self.allocator, fwd.upstream);
                    if (!entry.found_existing) {
                        entry.value_ptr.* = @intCast(self.forward_targets.items.len);
                        try self.forward_targets.append(self.allocator, fwd.upstream);
                    }
                    break :blk .{ .forward = .{ .upstream = fwd.upstream, .target_index = entry.value_ptr.* } };
                },
                .accept => .accept,
                .reject => |rej| if (rej.drop orelse false)
                    .reject_drop
                else if (rej.rcode) |token|
                    .{ .reject_rcode = .{ .token = token, .code = dns_match.baseCode(token) } }
                else
                    .reject_invalid,
                .reply => |*rep| .{ .reply = .{
                    .action = rep,
                    .code = dns_match.baseCode(rep.rcode),
                    .bound_resource = if (rep.resource) |res_name| (if (self.manager) |mgr| mgr.getResource(res_name) else null) else null,
                } },
                .modify => |*mod| blk: {
                    var compiled_ecs: ?packet.edns.EcsOption = null;
                    if (mod.set) |set| {
                        if (set.edns) |edns| {
                            if (edns.ecs) |cidr| {
                                // Invalid actions must still fail only when reached.
                                if (packet.edns.EcsOption.fromCidr(cidr, self.allocator)) |ecs| {
                                    errdefer self.allocator.free(ecs.address);
                                    try self.owned_ecs.append(self.allocator, ecs.address);
                                    compiled_ecs = ecs;
                                } else |err| switch (err) {
                                    error.OutOfMemory => return err,
                                    else => {},
                                }
                            }
                        }
                    }
                    const packet_action = if (mod.editsPacket()) mod else null;
                    if (packet_action != null) {
                        if (last_packet_edit) |idx| self.actions.items[idx].modify.has_following_modify = true;
                        last_packet_edit = self.actions.items.len;
                    }
                    break :blk .{ .modify = .{
                        .packet_action = packet_action,
                        .cache = if (mod.set) |set| set.cache else null,
                        .ecs = compiled_ecs,
                        .has_following_modify = false,
                    } };
                },
            };
            self.actions.appendAssumeCapacity(compiled);
        }
        return .{ .start = start, .len = @intCast(actions.len) };
    }

    fn compileBindings(self: *Predicates, names: []const []const u8) !?[]const ?*Resource {
        const manager = self.manager orelse return null;
        if (names.len == 0) return null;
        const refs = try self.allocator.alloc(?*Resource, names.len);
        errdefer self.allocator.free(refs);
        for (names, refs) |name, *ref| ref.* = manager.getResource(name);
        try self.owned_bindings.append(self.allocator, refs);
        return refs;
    }

    fn compileAddrMatcher(self: *Predicates, matcher: types.AddrMatcher) !CompiledAddrMatcher {
        var out = CompiledAddrMatcher{
            .raw_addrs = matcher.addrs,
            .resource_names = matcher.resource,
        };
        if (matcher.resource) |names| out.bound_resources = try self.compileBindings(names);
        if (matcher.addrs) |prefixes| {
            if (prefixes.len >= 16) {
                const ranges = try self.allocator.alloc(ipset.CidrRange, prefixes.len);
                defer self.allocator.free(ranges);
                for (prefixes, ranges) |prefix, *range| range.* = ipset.rangeFromPrefix(prefix);
                const split = try ipset.mergeRangesToSplitAddrRanges(self.allocator, ranges);
                errdefer {
                    self.allocator.free(split.v4);
                    self.allocator.free(split.v6);
                }
                try self.owned_splits.append(self.allocator, split);
                out.split_ranges = split;
            }
        }
        return out;
    }

    fn compileTypes(self: *Predicates, names: []const []const u8) !TypeSet {
        var set: TypeSet = .{};
        var extra_count: usize = 0;
        for (names) |name| {
            const code = packet.rr_types.queryTypeCodeFromString(name) orelse continue;
            if (code < 64) {
                set.mask |= @as(u64, 1) << @intCast(code);
            } else {
                extra_count += 1;
            }
        }
        if (extra_count > 0) {
            const extra = try self.allocator.alloc(u16, extra_count);
            errdefer self.allocator.free(extra);
            var pos: usize = 0;
            for (names) |name| {
                const code = packet.rr_types.queryTypeCodeFromString(name) orelse continue;
                if (code >= 64) {
                    extra[pos] = code;
                    pos += 1;
                }
            }
            try self.owned_types.append(self.allocator, extra);
            set.extra = extra;
        }
        return set;
    }

    fn compileDomainSet(self: *Predicates, values: []const []const u8, comptime is_suffix: bool) !?*const DomainSet {
        if (values.len < 32) return null;
        // Preserve legacy comparisons for noncanonical multiple trailing dots.
        for (values) |raw| {
            const trimmed = request_match.trimDomainTrailingDot(raw);
            if (trimmed.len > 1 and packet.name.isBoundary(trimmed, trimmed.len - 1)) return null;
        }

        const set = try self.allocator.create(DomainSet);
        set.* = .{};
        errdefer {
            set.map.deinit(self.allocator);
            self.allocator.destroy(set);
        }
        try set.map.ensureTotalCapacity(self.allocator, @intCast(values.len));

        for (values) |raw| {
            const trimmed = request_match.trimDomainTrailingDot(raw);
            if (is_suffix) {
                if (trimmed.len > 0 and trimmed[0] == '.') {
                    set.has_dotted = true;
                } else {
                    set.has_bare = true;
                }
            }
            const key = try request_match.lowerDomainKey(self.allocator, &self.owned_strings, &set.map, trimmed);
            set.map.putAssumeCapacity(key, {});
        }
        try self.owned_domain_sets.append(self.allocator, set);
        return set;
    }

    fn compileDomainMatcher(self: *Predicates, matcher: types.DomainMatcher, skip_sets: bool) !CompiledDomainMatcher {
        var out = CompiledDomainMatcher{
            .full_raw = matcher.full,
            .keyword = matcher.keyword,
            .suffix_raw = matcher.suffix,
            .prefix = matcher.prefix,
            .resource_names = matcher.resource,
        };
        if (matcher.resource) |names| out.bound_resources = try self.compileBindings(names);
        if (!skip_sets) {
            if (matcher.full) |values| out.full_set = try self.compileDomainSet(values, false);
            if (matcher.suffix) |values| out.suffix_set = try self.compileDomainSet(values, true);
        }
        if (matcher.regex) |patterns| out.regex_codes = try self.domain.add(self.allocator, patterns, pcre2.compileDomainCode);
        return out;
    }

    fn compileRRMatch(self: *Predicates, matcher: types.RRMatch) !CompiledRRMatch {
        var out = CompiledRRMatch{};
        if (matcher.type) |names| out.types = try self.compileTypes(names);
        if (matcher.name) |name| out.name = try self.compileDomainMatcher(name, false);
        if (matcher.rdata) |rdata| {
            var compiled_rdata = CompiledRdataMatcher{};
            if (rdata.addr) |addr| compiled_rdata.addr = try self.compileAddrMatcher(addr);
            if (rdata.domain) |domain| compiled_rdata.domain = try self.compileDomainMatcher(domain, false);
            if (rdata.text) |text| {
                var compiled_text = CompiledTextMatcher{
                    .full = text.full,
                    .keyword = text.keyword,
                };
                if (text.regex) |patterns| compiled_text.regex_codes = try self.text.add(self.allocator, patterns, pcre2.compileCode);
                compiled_rdata.text = compiled_text;
            }
            out.rdata = compiled_rdata;
        }
        return out;
    }

    fn compileRequestChildren(self: *Predicates, children: []const types.RequestMatch, gate: ?*const types.RequestMatch, skip_child_sets: bool, gate_node: *u32) anyerror!Span {
        if (children.len == 0) return .{};
        // Reserve contiguous slots first so recursive child appends do not interleave.
        const start: u32 = @intCast(self.child_indices.items.len);
        try self.child_indices.resize(self.allocator, start + children.len);
        for (children, 0..) |*child, i| {
            const child_idx = try self.compileRequestMatch(child, gate, skip_child_sets, gate_node);
            self.child_indices.items[start + i] = child_idx;
        }
        return .{ .start = start, .len = @intCast(children.len) };
    }

    fn compileResponseChildren(self: *Predicates, children: []const types.ResponseMatch) anyerror!Span {
        if (children.len == 0) return .{};
        const start: u32 = @intCast(self.child_indices.items.len);
        try self.child_indices.resize(self.allocator, start + children.len);
        for (children, 0..) |*child, i| {
            const child_idx = try self.compileResponseMatch(child);
            self.child_indices.items[start + i] = child_idx;
        }
        return .{ .start = start, .len = @intCast(children.len) };
    }

    fn compileRequestMatch(self: *Predicates, matcher: *const types.RequestMatch, gate: ?*const types.RequestMatch, skip_parent_sets: bool, gate_node: *u32) !u32 {
        const is_gate = matcher == gate;
        const skip_sets = skip_parent_sets or (is_gate and !(matcher.* == .qname and matcher.qname.resource != null));
        const compiled: CompiledRequestMatch = switch (matcher.*) {
            .@"and" => |children| .{ .@"and" = try self.compileRequestChildren(children, gate, skip_parent_sets, gate_node) },
            .@"or" => |children| .{ .@"or" = try self.compileRequestChildren(children, gate, skip_sets, gate_node) },
            .not => |child| .{ .not = try self.compileRequestMatch(child, gate, skip_parent_sets, gate_node) },
            .rcode => |names| .{ .rcode = dns_match.Rcodes.compile(names) },
            .flags => |flags| .{ .flags = flags },
            .listener => |listeners| .{ .listener = listeners },
            .mark => |mark| .{ .mark = CompiledMark.init(mark) },
            .qname => |domain| blk: {
                const m = try self.compileDomainMatcher(domain, skip_sets);
                const m_idx: u32 = @intCast(self.domain_matchers.items.len);
                try self.domain_matchers.append(self.allocator, m);
                break :blk .{ .qname = m_idx };
            },
            .qtype => |names| .{ .qtype = try self.compileTypes(names) },
            .source_addr => |addr| blk: {
                const m = try self.compileAddrMatcher(addr);
                const m_idx: u32 = @intCast(self.addr_matchers.items.len);
                try self.addr_matchers.append(self.allocator, m);
                break :blk .{ .source_addr = m_idx };
            },
            .exists => |exists| .{ .exists = exists },
            .edns => |edns| .{ .edns = edns },
            .time_range => |ranges| blk: {
                const start = self.time_transitions.items.len;
                try time_match.compile(ranges, self.allocator, &self.time_transitions);
                break :blk .{ .time_range = .{ .start = @intCast(start), .len = @intCast(self.time_transitions.items.len - start) } };
            },
        };
        const idx: u32 = @intCast(self.request_nodes.items.len);
        try self.request_nodes.append(self.allocator, compiled);
        if (is_gate) gate_node.* = idx;
        return idx;
    }

    fn compileResponseMatch(self: *Predicates, matcher: *const types.ResponseMatch) !u32 {
        const compiled: CompiledResponseMatch = switch (matcher.*) {
            .@"and" => |children| .{ .@"and" = try self.compileResponseChildren(children) },
            .@"or" => |children| .{ .@"or" = try self.compileResponseChildren(children) },
            .not => |child| .{ .not = try self.compileResponseMatch(child) },
            .rcode => |names| .{ .rcode = dns_match.Rcodes.compile(names) },
            .flags => |flags| .{ .flags = flags },
            .exists => |exists| .{ .exists = exists },
            .answer => |rr| blk: {
                const m = try self.compileRRMatch(rr);
                const m_idx: u32 = @intCast(self.rr_matchers.items.len);
                try self.rr_matchers.append(self.allocator, m);
                break :blk .{ .answer = m_idx };
            },
            .authority => |rr| blk: {
                const m = try self.compileRRMatch(rr);
                const m_idx: u32 = @intCast(self.rr_matchers.items.len);
                try self.rr_matchers.append(self.allocator, m);
                break :blk .{ .authority = m_idx };
            },
            .additional => |rr| blk: {
                const m = try self.compileRRMatch(rr);
                const m_idx: u32 = @intCast(self.rr_matchers.items.len);
                try self.rr_matchers.append(self.allocator, m);
                break :blk .{ .additional = m_idx };
            },
        };
        const idx: u32 = @intCast(self.response_nodes.items.len);
        try self.response_nodes.append(self.allocator, compiled);
        return idx;
    }
};
