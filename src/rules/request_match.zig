// Request matching and shared domain predicates.
const std = @import("std");
const types = @import("../config/mod.zig").types;
const dns_match = @import("dns_match.zig");
const rules_log = @import("logging.zig");
const logger = @import("../observability/logger.zig");
const request_ip_match = @import("request_ip_match.zig");
const request_time_match = @import("request_time_match.zig");
const predicates_mod = @import("predicates.zig");
pub const Scratch = predicates_mod.Scratch;
const Predicates = predicates_mod.Predicates;
const PatternSet = predicates_mod.PatternSet;
const CompiledDomainMatcher = predicates_mod.CompiledDomainMatcher;
const CompiledRequestMatch = predicates_mod.CompiledRequestMatch;
const NO_PROVEN = @import("request_index.zig").NO_PROVEN;
const packet = @import("../wire/dns/mod.zig");
const edns = @import("../wire/dns/edns/mod.zig");
const platform = @import("../platform/mod.zig");
const dns_resolve = platform.compat.dns_resolve;
const ResourceManager = @import("../resources/mod.zig").ResourceManager;

const SCOPE = "rules.match.request";

/// Marks borrow strings from the configuration.
pub const MarkList = std.array_hash_map.String(void);

pub const RequestMatchContext = struct {
    proven_node: u32 = NO_PROVEN,
    listener_name: ?[]const u8 = null,
    request_id: ?[]const u8 = null,
    result_allocator: ?std.mem.Allocator = null,
    marks: ?*MarkList = null,
    resource_manager: ?*ResourceManager = null,
    predicates: ?*const Predicates = null,
    scratch: ?*Scratch = null,
    source_addr: ?dns_resolve.Address = null,
    query_domain: ?[]const u8 = null,
    query_domain_lower: ?[]const u8 = null,
    query_type: ?u16 = null,
    request_packet: ?[]const u8 = null,
    request_header: ?packet.DnsHeader = null,
    request_edns: ?edns.EdnsOpt = null,
};

pub fn evaluateCompiledRequestMatch(
    nodes: []const CompiledRequestMatch,
    node_idx: u32,
    context: *const RequestMatchContext,
    allocator: std.mem.Allocator,
) !bool {
    if (context.proven_node == node_idx) return true;
    return switch (nodes[node_idx]) {
        .@"and" => |children| {
            for (children.slice(context.predicates.?.child_indices.items)) |child_idx| {
                if (!try evaluateCompiledRequestMatch(nodes, child_idx, context, allocator)) return false;
            }
            return true;
        },
        .@"or" => |children| {
            for (children.slice(context.predicates.?.child_indices.items)) |child_idx| {
                if (try evaluateCompiledRequestMatch(nodes, child_idx, context, allocator)) return true;
            }
            return false;
        },
        .not => |child_idx| !try evaluateCompiledRequestMatch(nodes, child_idx, context, allocator),
        .rcode => |codes| {
            const header = context.request_header orelse return false;
            return codes.matches(header, null, 0);
        },
        .flags => |flags| {
            const header = context.request_header orelse return false;
            return dns_match.matchRequestFlags(flags, header);
        },
        .listener => |listener_names| matchListener(listener_names, context),
        .mark => |expected| {
            const marks_ptr = context.marks orelse return false;
            return marks_ptr.contains(expected);
        },
        .qname => |matcher_idx| {
            const domain = context.query_domain_lower orelse context.query_domain orelse return false;
            const matcher = &context.predicates.?.domain_matchers.items[matcher_idx];
            return matchCompiledDomainValue(matcher, domain, .{
                .normalized = context.query_domain_lower != null,
                .request_id = context.request_id,
                .resource_manager = context.resource_manager,
                .predicates = context.predicates,
                .scratch = context.scratch,
            }, allocator);
        },
        .qtype => |type_set| type_set.matches(context.query_type orelse return false),
        .source_addr => |matcher_idx| request_ip_match.matchCompiledSourceAddr(&context.predicates.?.addr_matchers.items[matcher_idx], context),
        .exists => |exists_match| matchExists(exists_match, context),
        .edns => |edns_match| matchEdns(edns_match, context),
        .time_range => |ranges| try request_time_match.matchTimeRange(ranges),
    };
}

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
    var stack_buf: [packet.name.MAX_WIRE_BYTES]u8 = undefined;
    const ctx_domain: NormalizedDomainView = if (context.normalized)
        .{ .value = trimDomainTrailingDot(domain) }
    else
        try normalizeDomainForMatch(domain, &stack_buf, allocator);
    defer if (ctx_domain.owned) |owned| allocator.free(owned);

    const has_extra_trailing_dot = ctx_domain.value.len > 1 and ctx_domain.value[ctx_domain.value.len - 1] == '.';

    if (matcher.full_set) |set| {
        if (!has_extra_trailing_dot) {
            if (set.containsFull(ctx_domain.value)) return true;
        } else if (matcher.full_raw) |values| {
            if (matchesLinearDomains(values, ctx_domain.value, false)) return true;
        }
    } else if (matcher.full_raw) |values| {
        if (matchesLinearDomains(values, ctx_domain.value, false)) return true;
    }

    if (matcher.keyword) |keywords| {
        for (keywords) |keyword| {
            if (domainContains(ctx_domain.value, keyword)) return true;
        }
    }

    if (matcher.suffix_set) |set| {
        if (!has_extra_trailing_dot) {
            if (set.containsSuffix(ctx_domain.value)) return true;
        } else if (matcher.suffix_raw) |values| {
            if (matchesLinearDomains(values, ctx_domain.value, true)) return true;
        }
    } else if (matcher.suffix_raw) |values| {
        if (matchesLinearDomains(values, ctx_domain.value, true)) return true;
    }

    if (matcher.prefix) |prefixes| {
        for (prefixes) |raw_prefix| {
            const prefix = trimDomainTrailingDot(raw_prefix);
            if (std.ascii.startsWithIgnoreCase(ctx_domain.value, prefix)) {
                if (prefix.len == ctx_domain.value.len) return true;
                if (ctx_domain.value.len > prefix.len and ctx_domain.value[prefix.len] == '.') return true;
            }
        }
    }

    if (matcher.regex_codes) |codes| {
        if (try PatternSet.matchCodes(codes, ctx_domain.value, context.scratch orelse return error.UncompiledRegex)) return true;
    }

    if (matcher.resource_names) |resource_names| {
        const resources = context.resource_manager orelse {
            rules_log.debugWithOptionalId(SCOPE, context.request_id, "资源管理器未初始化，跳过 resource 匹配", .{});
            return false;
        };
        const bound = if (context.predicates) |store| (if (store.manager == resources) matcher.bound_resources else null) else null;
        for (resource_names, 0..) |resource_name, i| {
            if (context.request_id) |rid| {
                logger.debugWithId(SCOPE, rid, "检查资源匹配: domain={s} resource={s}", .{ ctx_domain.value, resource_name });
            }
            const resource = (if (bound) |refs| refs[i] else resources.getResource(resource_name)) orelse continue;
            if (try @import("../resources/query/snapshot_match.zig").matchDomain(resources, resource, ctx_domain.value, true)) {
                if (context.request_id) |rid| {
                    logger.debugWithId(SCOPE, rid, "资源匹配成功: domain={s} resource={s}", .{ ctx_domain.value, resource_name });
                }
                return true;
            }
        }
        if (context.request_id) |rid| {
            logger.debugWithId(SCOPE, rid, "资源匹配未命中: domain={s}", .{ctx_domain.value});
        }
    }

    return false;
}

const NormalizedDomainView = struct {
    value: []const u8,
    owned: ?[]u8 = null,
};

fn normalizeDomainForMatch(domain: []const u8, stack_buf: []u8, allocator: std.mem.Allocator) !NormalizedDomainView {
    const trimmed = trimDomainTrailingDot(domain);
    for (trimmed) |ch| {
        if (std.ascii.isUpper(ch)) {
            if (trimmed.len <= stack_buf.len) return .{ .value = std.ascii.lowerString(stack_buf, trimmed) };
            const owned = try std.ascii.allocLowerString(allocator, trimmed);
            return .{ .value = owned, .owned = owned };
        }
    }
    return .{ .value = trimmed };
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
