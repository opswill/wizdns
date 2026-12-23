// Request matching and shared domain predicates.
const std = @import("std");
const types = @import("../config/mod.zig").types;
const dns_match = @import("dns_match.zig");
const rules_log = @import("logging.zig");
const logger = @import("../observability/logger.zig");
const request_ip_match = @import("request_ip_match.zig");
const request_time_match = @import("request_time_match.zig");
const RegexStore = @import("regex_store.zig").RegexStore;
const packet = @import("../wire/dns/mod.zig");
const edns = @import("../wire/dns/edns/mod.zig");
const platform = @import("../platform/mod.zig");
const dns_resolve = platform.compat.dns_resolve;
const ResourceManager = @import("../resources/mod.zig").ResourceManager;

const SCOPE = "rules.match.request";

/// Marks borrow strings from the configuration.
pub const MarkList = std.ArrayList([]const u8);

pub fn appendMark(marks: *MarkList, allocator: std.mem.Allocator, mark: []const u8) !void {
    for (marks.items) |existing| {
        if (std.mem.eql(u8, existing, mark)) return;
    }
    try marks.append(allocator, mark);
}

pub const RequestMatchContext = struct {
    listener_name: ?[]const u8 = null,
    request_id: ?[]const u8 = null,
    result_allocator: ?std.mem.Allocator = null,
    marks: ?*MarkList = null,
    resource_manager: ?*ResourceManager = null,
    regex_store: ?*const RegexStore = null,
    source_addr: ?dns_resolve.Address = null,
    query_domain: ?[]const u8 = null,
    query_domain_lower: ?[]const u8 = null,
    query_type: ?u16 = null,
    request_packet: ?[]const u8 = null,
    request_header: ?packet.DnsHeader = null,
    request_edns: ?edns.EdnsOpt = null,
};

pub fn evaluateRequestMatch(
    match: *const types.RequestMatch,
    context: *const RequestMatchContext,
    allocator: std.mem.Allocator,
) !bool {
    return switch (match.*) {
        .@"and" => |conditions| {
            for (conditions) |*cond| {
                const result = try evaluateRequestMatch(cond, context, allocator);
                if (!result) return false;
            }
            return true;
        },
        .@"or" => |conditions| {
            for (conditions) |*cond| {
                const result = try evaluateRequestMatch(cond, context, allocator);
                if (result) return true;
            }
            return false;
        },
        .not => |cond| {
            const result = try evaluateRequestMatch(cond, context, allocator);
            return !result;
        },
        .rcode => |rcodes| {
            const header = context.request_header orelse return false;
            return dns_match.matchRcodeList(rcodes, header, null, 0);
        },
        .flags => |flags| {
            const header = context.request_header orelse return false;
            return dns_match.matchRequestFlags(flags, header);
        },
        .listener => |listener_names| {
            return matchListener(listener_names, context);
        },
        .mark => |expected| {
            const marks_ptr = context.marks orelse return false;
            for (marks_ptr.items) |m| {
                if (std.mem.eql(u8, m, expected)) return true;
            }
            return false;
        },
        .qname => |qname_matcher| {
            return try matchQueryDomain(&qname_matcher, context, allocator);
        },
        .qtype => |qtypes| {
            return matchQueryType(qtypes, context);
        },
        .source_addr => |sources| {
            return request_ip_match.matchSourceAddr(sources, context);
        },
        .exists => |exists_match| {
            return matchExists(exists_match, context);
        },
        .edns => |edns_match| {
            return matchEdns(edns_match, context);
        },
        .time_range => |ranges| {
            return try request_time_match.matchTimeRange(ranges);
        },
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
    request_id: ?[]const u8 = null,
    resource_manager: ?*ResourceManager = null,
    regex_store: ?*const RegexStore = null,
};

pub fn matchQueryDomain(
    matcher: *const types.DomainMatcher,
    context: *const RequestMatchContext,
    allocator: std.mem.Allocator,
) !bool {
    const domain = context.query_domain_lower orelse context.query_domain orelse return false;
    return matchDomainValue(matcher, domain, .{
        .request_id = context.request_id,
        .resource_manager = context.resource_manager,
        .regex_store = context.regex_store,
    }, allocator);
}

pub fn matchDomainValue(
    matcher: *const types.DomainMatcher,
    domain: []const u8,
    context: DomainValueMatchContext,
    allocator: std.mem.Allocator,
) !bool {
    var stack_buf: [packet.name.MAX_WIRE_BYTES]u8 = undefined;
    const ctx_domain = try normalizeDomainForMatch(domain, &stack_buf, allocator);
    defer if (ctx_domain.owned) |owned| allocator.free(owned);

    if (matcher.full) |domains| {
        for (domains) |d| {
            if (domainEql(d, ctx_domain.value)) return true;
        }
    }

    if (matcher.keyword) |keywords| {
        for (keywords) |keyword| {
            if (domainContains(ctx_domain.value, keyword)) return true;
        }
    }

    if (matcher.suffix) |suffixes| {
        for (suffixes) |raw_suffix| {
            const suffix = trimDomainTrailingDot(raw_suffix);
            if (domainEql(suffix, ctx_domain.value)) {
                return true;
            } else if (std.ascii.endsWithIgnoreCase(ctx_domain.value, suffix)) {
                const prefix_len = ctx_domain.value.len - suffix.len;

                // A leading dot already supplies the label boundary.
                if (suffix.len > 0 and suffix[0] == '.') {
                    return true;
                }

                if (prefix_len > 0 and ctx_domain.value[prefix_len - 1] == '.') {
                    return true;
                }
            }
        }
    }

    if (matcher.prefix) |prefixes| {
        for (prefixes) |raw_prefix| {
            const prefix = trimDomainTrailingDot(raw_prefix);
            if (std.ascii.startsWithIgnoreCase(ctx_domain.value, prefix)) {
                if (prefix.len == ctx_domain.value.len) {
                    return true;
                }
                if (ctx_domain.value.len > prefix.len and ctx_domain.value[prefix.len] == '.') {
                    return true;
                }
            }
        }
    }

    if (matcher.regex) |patterns| {
        const regex_store = context.regex_store orelse return error.UncompiledRegex;
        if (try regex_store.domain.matchAny(patterns, ctx_domain.value)) return true;
    }

    if (matcher.resource) |resource_names| {
        const resources = context.resource_manager orelse {
            rules_log.debugWithOptionalId(SCOPE, context.request_id, "资源管理器未初始化，跳过 resource 匹配", .{});
            return false;
        };
        for (resource_names) |resource_name| {
            if (context.request_id) |rid| {
                logger.debugWithId(SCOPE, rid, "检查资源匹配: domain={s} resource={s}", .{ ctx_domain.value, resource_name });
            }
            if (try resources.isDomainInResource(resource_name, ctx_domain.value)) {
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

fn matchQueryType(qtypes: []const []const u8, context: *const RequestMatchContext) bool {
    const ctx_qtype = context.query_type orelse return false;

    for (qtypes) |qtype_str| {
        const qtype = packet.rr_types.queryTypeCodeFromString(qtype_str) orelse continue;
        if (qtype == ctx_qtype) {
            return true;
        }
    }
    return false;
}

fn matchExists(
    exists_match: types.RequestExistsMatch,
    context: *const RequestMatchContext,
) bool {
    if (exists_match.mark) |should_have_mark| {
        const has_mark = if (context.marks) |marks_ptr| marks_ptr.items.len > 0 else false;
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
