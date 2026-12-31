// Request matching and shared domain predicates.
const std = @import("std");
const types = @import("../config/mod.zig").types;
const dns_match = @import("dns_match.zig");
const rules_log = @import("logging.zig");
const logger = @import("../observability/logger.zig");
const time_match = @import("request_time_match.zig");
const request_ip_match = @import("request_ip_match.zig");
const predicates_mod = @import("predicates.zig");
pub const Scratch = predicates_mod.Scratch;
const Predicates = predicates_mod.Predicates;
const PatternSet = predicates_mod.PatternSet;
const CompiledDomainMatcher = predicates_mod.CompiledDomainMatcher;
const packet = @import("../wire/dns/mod.zig");
const edns = @import("../wire/dns/edns/mod.zig");
const platform = @import("../platform/mod.zig");
const dns_resolve = platform.compat.dns_resolve;
const ResourceManager = @import("../resources/mod.zig").ResourceManager;

const SCOPE = "rules.match.request";

/// Marks borrow strings from the configuration.
pub const MarkList = std.array_hash_map.String(void);

pub const RequestMatchContext = struct {
    listener_name: ?[]const u8 = null,
    request_id: ?[]const u8 = null,
    result_allocator: ?std.mem.Allocator = null,
    marks: ?*MarkList = null,
    resource_manager: ?*ResourceManager = null,
    source_addr: ?dns_resolve.Address = null,
    query_domain: ?[]const u8 = null,
    query_domain_lower: ?[]const u8 = null,
    query_type: ?u16 = null,
    request_packet: ?[]const u8 = null,
    request_header: ?packet.DnsHeader = null,
    request_edns: ?edns.EdnsOpt = null,
};

pub const Evaluation = struct {
    context: *const RequestMatchContext,
    predicates: *const Predicates,
    allocator: std.mem.Allocator,
    scratch: Scratch = .{},

    pub inline fn matchesStep(self: *Evaluation, node_idx: u32, proven_node: u32) !bool {
        if (proven_node == node_idx) return true;
        const node = &self.predicates.request_nodes.items[node_idx];
        if (node.* == .mark) return self.matchesMark(&node.mark);
        if (node.* == .source_addr) return self.matchesSource(node.source_addr);
        if (node.* == .exists) return matchExists(node.exists, self.context);
        return self.matches(node_idx, proven_node);
    }

    fn matchesSource(self: *const Evaluation, index: u32) bool {
        return request_ip_match.matchCompiledSourceAddr(&self.predicates.addr_matchers.items[index], self.context, self.predicates.manager);
    }

    fn matchesMark(self: *const Evaluation, expected: *const predicates_mod.CompiledMark) bool {
        const marks_ptr = self.context.marks orelse return false;
        // Adjacent continue steps commonly consume the last mark just written.
        const keys = marks_ptr.keys();
        if (keys.len != 0 and std.mem.eql(u8, keys[keys.len - 1], expected.name)) return true;
        return marks_ptr.containsAdapted(expected, predicates_mod.CompiledMark.Lookup{});
    }

    fn matches(self: *Evaluation, node_idx: u32, proven_node: u32) !bool {
        const context = self.context;
        const store = self.predicates;
        return switch (store.request_nodes.items[node_idx]) {
            .@"and" => |children| {
                for (children.slice(store.child_indices.items)) |child_idx| {
                    // extractGate only descends through AND after checking the root.
                    if (child_idx == proven_node) continue;
                    if (!try self.matches(child_idx, proven_node)) return false;
                }
                return true;
            },
            .@"or" => |children| {
                for (children.slice(store.child_indices.items)) |child_idx| {
                    if (try self.matches(child_idx, proven_node)) return true;
                }
                return false;
            },
            .not => |child_idx| !try self.matches(child_idx, proven_node),
            .rcode => |codes| {
                const header = context.request_header orelse return false;
                return codes.matches(header, null, 0);
            },
            .flags => |flags| {
                const header = context.request_header orelse return false;
                return dns_match.matchRequestFlags(flags, header);
            },
            .listener => |listener_names| matchListener(listener_names, context),
            .mark => |*expected| self.matchesMark(expected),
            .qname => |matcher_idx| {
                const domain = context.query_domain_lower orelse context.query_domain orelse return false;
                const matcher = &store.domain_matchers.items[matcher_idx];
                return matchCompiledDomainValue(matcher, domain, .{
                    .normalized = context.query_domain_lower != null,
                    .request_id = context.request_id,
                    .resource_manager = context.resource_manager,
                    .predicates = store,
                    .scratch = &self.scratch,
                }, self.allocator);
            },
            .qtype => |type_set| type_set.matches(context.query_type orelse return false),
            .source_addr => |matcher_idx| self.matchesSource(matcher_idx),
            .exists => |exists_match| matchExists(exists_match, context),
            .edns => |edns_match| matchEdns(edns_match, context),
            .time_range => |ranges| try time_match.matches(ranges.slice(store.time_transitions.items)),
        };
    }
};

fn matchListener(listener_names: []const []const u8, context: *const RequestMatchContext) bool {
    const ctx_listener = context.listener_name orelse return false;
    for (listener_names) |name| {
        if (std.mem.eql(u8, name, ctx_listener)) {
            return true;
        }
    }
    return false;
}

pub const DomainValueMatchContext = struct {
    normalized: bool = false,
    request_id: ?[]const u8 = null,
    resource_manager: ?*ResourceManager = null,
    predicates: ?*const Predicates = null,
    scratch: ?*Scratch = null,
};

fn matchesLinearDomains(values: []const []const u8, domain: []const u8, comptime suffix: bool) bool {
    for (values) |raw| {
        const value = if (suffix) trimDomainTrailingDot(raw) else raw;
        if (domainEql(value, domain)) return true;
        if (suffix and std.ascii.endsWithIgnoreCase(domain, value)) {
            const prefix = domain.len - value.len;
            if ((value.len > 0 and value[0] == '.') or (prefix > 0 and domain[prefix - 1] == '.')) return true;
        }
    }
    return false;
}

pub fn matchCompiledDomainValue(
    matcher: *const CompiledDomainMatcher,
    domain: []const u8,
    context: DomainValueMatchContext,
    allocator: std.mem.Allocator,
) !bool {
    if (context.normalized) return matchNormalized(matcher, trimDomainTrailingDot(domain), context);
    var stack_buf: [packet.name.MAX_PRESENTATION_BYTES]u8 = undefined;
    const view = try normalizeDomainForMatch(domain, &stack_buf, allocator);
    defer if (view.owned) |owned| allocator.free(owned);
    return matchNormalized(matcher, view.value, context);
}

fn matchNormalized(matcher: *const CompiledDomainMatcher, value: []const u8, context: DomainValueMatchContext) !bool {
    const has_extra_trailing_dot = value.len > 1 and value[value.len - 1] == '.';

    if (matcher.full_set) |set| {
        if (!has_extra_trailing_dot) {
            if (set.containsFull(value)) return true;
        } else if (matcher.full_raw) |values| {
            if (matchesLinearDomains(values, value, false)) return true;
        }
    } else if (matcher.full_raw) |values| {
        if (matchesLinearDomains(values, value, false)) return true;
    }

    if (matcher.keyword) |keywords| {
        for (keywords) |keyword| {
            if (domainContains(value, keyword)) return true;
        }
    }

    if (matcher.suffix_set) |set| {
        if (!has_extra_trailing_dot) {
            if (set.containsSuffix(value)) return true;
        } else if (matcher.suffix_raw) |values| {
            if (matchesLinearDomains(values, value, true)) return true;
        }
    } else if (matcher.suffix_raw) |values| {
        if (matchesLinearDomains(values, value, true)) return true;
    }

    if (matcher.prefix) |prefixes| {
        for (prefixes) |raw_prefix| {
            const prefix = trimDomainTrailingDot(raw_prefix);
            if (std.ascii.startsWithIgnoreCase(value, prefix)) {
                if (prefix.len == value.len) return true;
                if (value.len > prefix.len and value[prefix.len] == '.') return true;
            }
        }
    }

    if (matcher.regex_codes) |codes| {
        if (try PatternSet.matchCodes(codes, value, context.scratch orelse return error.UncompiledRegex)) return true;
    }

    if (matcher.resource_names) |resource_names| {
        const resources = context.resource_manager orelse {
            rules_log.debugWithOptionalId(SCOPE, context.request_id, "资源管理器未初始化，跳过 resource 匹配", .{});
            return false;
        };
        const bound = if (context.predicates) |store| (if (store.manager == resources) matcher.bound_resources else null) else null;
        for (resource_names, 0..) |resource_name, i| {
            if (context.request_id) |rid| {
                logger.debugWithId(SCOPE, rid, "检查资源匹配: domain={s} resource={s}", .{ value, resource_name });
            }
            const resource = (if (bound) |refs| refs[i] else resources.getResource(resource_name)) orelse continue;
            if (try @import("../resources/query/snapshot_match.zig").matchDomain(resources, resource, value, true)) {
                if (context.request_id) |rid| {
                    logger.debugWithId(SCOPE, rid, "资源匹配成功: domain={s} resource={s}", .{ value, resource_name });
                }
                return true;
            }
        }
        if (context.request_id) |rid| {
            logger.debugWithId(SCOPE, rid, "资源匹配未命中: domain={s}", .{value});
        }
    }

    return false;
}

const NormalizedDomainView = struct {
    value: []const u8,
    owned: ?[]u8 = null,
};

pub fn hasUpperAscii(value: []const u8) bool {
    if (value.len < 8) {
        for (value) |ch| if (std.ascii.isUpper(ch)) return true;
        return false;
    }
    if (value.len <= 16) return upperEnds(8, value);

    var tail = value;
    while (tail.len > 32) {
        const Bytes = @Vector(16, u8);
        const bytes: Bytes = tail[0..16].*;
        if (@reduce(.Or, (bytes -% @as(Bytes, @splat('A'))) < @as(Bytes, @splat(26)))) return true;
        tail = tail[16..];
    }
    return upperEnds(16, tail);
}

// The first and last blocks cover the slice and may overlap. Check both in parallel.
inline fn upperEnds(comptime width: usize, value: []const u8) bool {
    const Bytes = @Vector(width, u8);
    const first: Bytes = value[0..width].*;
    const last: Bytes = value[value.len - width ..][0..width].*;
    const base: Bytes = @splat('A');
    return @reduce(.Or, @min(first -% base, last -% base) < @as(Bytes, @splat(26)));
}

fn normalizeDomainForMatch(domain: []const u8, stack_buf: []u8, allocator: std.mem.Allocator) !NormalizedDomainView {
    const trimmed = trimDomainTrailingDot(domain);
    if (!hasUpperAscii(trimmed)) return .{ .value = trimmed };
    if (trimmed.len <= stack_buf.len) return .{ .value = std.ascii.lowerString(stack_buf, trimmed) };
    const owned = try std.ascii.allocLowerString(allocator, trimmed);
    return .{ .value = owned, .owned = owned };
}

pub inline fn lowerDomainKey(allocator: std.mem.Allocator, owned_keys: *std.ArrayList([]u8), map: anytype, trimmed: []const u8) ![]const u8 {
    // Lowercase keys can borrow configuration storage for the index lifetime.
    if (!hasUpperAscii(trimmed)) return trimmed;
    return ownLowerDomainKey(allocator, owned_keys, map, trimmed);
}

fn ownLowerDomainKey(allocator: std.mem.Allocator, owned_keys: *std.ArrayList([]u8), map: anytype, trimmed: []const u8) ![]const u8 {
    var buf: [packet.name.MAX_WIRE_BYTES]u8 = undefined;
    const owned = if (trimmed.len <= buf.len) blk: {
        const lower = std.ascii.lowerString(&buf, trimmed);
        if (map.getKey(lower)) |key| return key;
        break :blk try allocator.dupe(u8, lower);
    } else try std.ascii.allocLowerString(allocator, trimmed);
    errdefer allocator.free(owned);
    try owned_keys.append(allocator, owned);
    return owned;
}

pub fn trimDomainTrailingDot(domain: []const u8) []const u8 {
    if (domain.len > 1 and domain[domain.len - 1] == '.') return domain[0 .. domain.len - 1];
    return domain;
}

fn domainEql(a: []const u8, b: []const u8) bool {
    return std.ascii.eqlIgnoreCase(trimDomainTrailingDot(a), trimDomainTrailingDot(b));
}

fn domainContains(domain: []const u8, keyword: []const u8) bool {
    const needle = trimDomainTrailingDot(keyword);
    if (needle.len == 0) return true;
    if (needle.len > domain.len) return false;
    var i: usize = 0;
    while (i + needle.len <= domain.len) : (i += 1) {
        if (std.ascii.eqlIgnoreCase(domain[i .. i + needle.len], needle)) return true;
    }
    return false;
}

fn matchExists(
    exists_match: types.RequestExistsMatch,
    context: *const RequestMatchContext,
) bool {
    if (exists_match.mark) |should_have_mark| {
        const has_mark = if (context.marks) |marks_ptr| marks_ptr.count() != 0 else false;
        if (has_mark != should_have_mark) return false;
    }

    const expected = exists_match.edns orelse return true;
    return dns_match.matchEdnsExists(expected, context.request_edns);
}

fn matchEdns(
    edns_match: types.EdnsValueMatch,
    context: *const RequestMatchContext,
) bool {
    const edns_opt = context.request_edns orelse return false;
    const should_have_do = edns_match.dnssec_ok orelse return false;
    return edns_opt.dnssec_ok == should_have_do;
}
