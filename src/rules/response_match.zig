// DNS response and record matching.
const std = @import("std");
const types = @import("../config/mod.zig").types;
const dns_match = @import("dns_match.zig");
const rules_log = @import("logging.zig");
const packet = @import("../wire/dns/mod.zig");
const edns = @import("../wire/dns/edns/mod.zig");
const QueryType = packet.rr_types.QueryType;
const request_match = @import("request_match.zig");
const request_ip_match = @import("request_ip_match.zig");
const RegexStore = @import("regex_store.zig").RegexStore;
const platform = @import("../platform/mod.zig");
const dns_resolve = platform.compat.dns_resolve;
const ResourceManager = @import("../resources/mod.zig").ResourceManager;

const SCOPE = "rules.match.response";

pub const ResponseMatchContext = struct {
    request_id: ?[]const u8 = null,
    resource_manager: ?*ResourceManager = null,
    regex_store: ?*const RegexStore = null,
    response_packet: ?[]const u8 = null,
    response_header: ?packet.DnsHeader = null,
    response_edns: ?edns.EdnsOpt = null,
};

pub fn evaluateResponseMatch(
    match: *const types.ResponseMatch,
    context: *const ResponseMatchContext,
    allocator: std.mem.Allocator,
) !bool {
    var parse_cache = packet.response_sections.Cache.init(allocator);
    defer parse_cache.deinit();

    return evaluateResponseMatchWithCache(match, context, allocator, &parse_cache);
}

pub fn evaluateResponseMatchWithCache(
    match: *const types.ResponseMatch,
    context: *const ResponseMatchContext,
    allocator: std.mem.Allocator,
    parse_cache: *packet.response_sections.Cache,
) !bool {
    return switch (match.*) {
        .@"and" => |conditions| {
            for (conditions) |*cond| {
                const result = try evaluateResponseMatchWithCache(cond, context, allocator, parse_cache);
                if (!result) return false;
            }
            return true;
        },
        .@"or" => |conditions| {
            for (conditions) |*cond| {
                const result = try evaluateResponseMatchWithCache(cond, context, allocator, parse_cache);
                if (result) return true;
            }
            return false;
        },
        .not => |cond| {
            const result = try evaluateResponseMatchWithCache(cond, context, allocator, parse_cache);
            return !result;
        },
        .rcode => |rcodes| {
            const header = context.response_header orelse return false;
            const extended_rcode = if (context.response_edns) |opt| opt.extended_rcode else 0;
            return dns_match.matchRcodeList(rcodes, header, context.response_packet, extended_rcode);
        },
        .flags => |flags| {
            const header = context.response_header orelse return false;
            return dns_match.matchResponseFlags(flags, header);
        },
        .exists => |exists_match| {
            return matchExists(exists_match, context);
        },
        .answer => |rr_match| {
            return try matchSection(.answer, &rr_match, context, allocator, parse_cache);
        },
        .authority => |rr_match| {
            return try matchSection(.authority, &rr_match, context, allocator, parse_cache);
        },
        .additional => |rr_match| {
            return try matchSection(.additional, &rr_match, context, allocator, parse_cache);
        },
    };
}

fn matchExists(exists_match: types.ResponseExistsMatch, context: *const ResponseMatchContext) bool {
    const header = context.response_header orelse return false;

    if (exists_match.answer) |should_exist| {
        const has_answer = header.ancount > 0;
        if (has_answer != should_exist) return false;
    }

    if (exists_match.authority) |should_exist| {
        const has_authority = header.nscount > 0;
        if (has_authority != should_exist) return false;
    }

    if (exists_match.additional) |should_exist| {
        const has_additional = header.arcount > 0;
        if (has_additional != should_exist) return false;
    }

    const expected = exists_match.edns orelse return true;
    return dns_match.matchEdnsExists(expected, context.response_edns);
}

fn matchSection(
    section: packet.response_sections.Section,
    rr_match: *const types.RRMatch,
    context: *const ResponseMatchContext,
    allocator: std.mem.Allocator,
    parse_cache: *packet.response_sections.Cache,
) !bool {
    const response_packet = context.response_packet orelse return false;
    const response_header = context.response_header orelse return false;
    const section_rrs = try parse_cache.getSection(section, response_packet, response_header);
    if (section_rrs.len == 0) return false;

    for (section_rrs) |rr| {
        if (try matchRR(&rr, rr_match, context, allocator)) {
            return true;
        }
    }

    return false;
}

fn matchRR(
    rr: *const packet.DnsResourceRecord,
    rr_match: *const types.RRMatch,
    context: *const ResponseMatchContext,
    allocator: std.mem.Allocator,
) !bool {
    if (rr_match.type) |type_list| {
        var type_matched = false;
        for (type_list) |type_str| {
            const qtype = packet.rr_types.queryTypeCodeFromString(type_str) orelse continue;
            if (qtype == rr.rtype) {
                type_matched = true;
                break;
            }
        }
        if (!type_matched) return false;
    }

    if (rr_match.name) |name_matcher| {
        const domain_ctx = request_match.DomainValueMatchContext{
            .request_id = context.request_id,
            .resource_manager = context.resource_manager,
            .regex_store = context.regex_store,
        };
        if (!try request_match.matchDomainValue(&name_matcher, rr.name, domain_ctx, allocator)) {
            return false;
        }
    }

    if (rr_match.rdata) |rdata_matcher| {
        if (!try matchRdata(rr, &rdata_matcher, context, allocator)) {
            return false;
        }
    }

    return true;
}

fn matchRdata(
    rr: *const packet.DnsResourceRecord,
    rdata_matcher: *const types.RdataMatcher,
    context: *const ResponseMatchContext,
    allocator: std.mem.Allocator,
) !bool {
    if (rdata_matcher.addr) |addr_matcher| {
        const ip: ?dns_resolve.IpBytes = if (rr.rtype == QueryType.A.toU16() and rr.rdata.len == 4)
            .{ .ip4 = rr.rdata[0..4].* }
        else if (rr.rtype == QueryType.AAAA.toU16() and rr.rdata.len == 16)
            .{ .ip6 = rr.rdata[0..16].* }
        else
            null;
        if (ip) |bytes| {
            if (addr_matcher.addrs) |patterns| {
                if (request_ip_match.matchIpAgainstPatterns(bytes, patterns)) return true;
            }
            if (addr_matcher.resource) |names| {
                const resources = context.resource_manager orelse {
                    rules_log.debugWithOptionalId(SCOPE, context.request_id, "资源管理器未初始化，跳过 resource 匹配", .{});
                    return false;
                };
                const addr = switch (bytes) {
                    .ip4 => |v4| dns_resolve.initIp4(v4, 0),
                    .ip6 => |v6| dns_resolve.initIp6(v6, 0, 0, 0),
                };
                for (names) |name| {
                    if (resources.isAddrInResource(name, addr)) return true;
                }
            }
        }
    }

    if (rdata_matcher.domain) |domain_matcher| {
        const response_packet = context.response_packet orelse return false;
        const domain = try packet.extractDomainFromRdata(rr, response_packet, allocator);
        if (domain) |d| {
            defer allocator.free(d);
            const domain_ctx = request_match.DomainValueMatchContext{
                .request_id = context.request_id,
                .resource_manager = context.resource_manager,
                .regex_store = context.regex_store,
            };
            if (try request_match.matchDomainValue(&domain_matcher, d, domain_ctx, allocator)) {
                return true;
            }
        }
    }

    if (rdata_matcher.text) |text_matcher| {
        if (rr.rtype == QueryType.TXT.toU16()) {
            const text = try packet.extractTextFromRdata(rr, allocator);
            if (text) |t| {
                defer allocator.free(t);
                if (try matchText(&text_matcher, t, context)) {
                    return true;
                }
            }
        }
    }

    return false;
}

fn matchText(
    text_matcher: *const types.TextMatcher,
    text: []const u8,
    context: *const ResponseMatchContext,
) !bool {
    if (text_matcher.full) |full_list| {
        for (full_list) |f| {
            if (std.mem.eql(u8, f, text)) return true;
        }
    }

    if (text_matcher.keyword) |keywords| {
        for (keywords) |keyword| {
            if (std.mem.find(u8, text, keyword) != null) return true;
        }
    }

    if (text_matcher.regex) |patterns| {
        const regex_store = context.regex_store orelse return error.UncompiledRegex;
        if (try regex_store.text.matchAny(patterns, text)) return true;
    }

    return false;
}
