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
const predicates_mod = @import("predicates.zig");
const Predicates = predicates_mod.Predicates;
const PatternSet = predicates_mod.PatternSet;
const CompiledResponseMatch = predicates_mod.CompiledResponseMatch;
const CompiledRRMatch = predicates_mod.CompiledRRMatch;
const CompiledRdataMatcher = predicates_mod.CompiledRdataMatcher;
const CompiledTextMatcher = predicates_mod.CompiledTextMatcher;
const platform = @import("../platform/mod.zig");
const dns_resolve = platform.compat.dns_resolve;
const ResourceManager = @import("../resources/mod.zig").ResourceManager;

const SCOPE = "rules.match.response";

pub const ResponseMatchContext = struct {
    request_id: ?[]const u8 = null,
    resource_manager: ?*ResourceManager = null,
    predicates: ?*const Predicates = null,
    scratch: ?*predicates_mod.Scratch = null,
    response_packet: ?[]const u8 = null,
    response_header: ?packet.DnsHeader = null,
    response_edns: ?edns.EdnsOpt = null,
};

pub fn evaluateCompiledResponseMatchWithCache(
    nodes: []const CompiledResponseMatch,
    node_idx: u32,
    context: *const ResponseMatchContext,
    allocator: std.mem.Allocator,
    parse_cache: *packet.response_sections.Cache,
) !bool {
    return switch (nodes[node_idx]) {
        .@"and" => |children| {
            for (children.slice(context.predicates.?.child_indices.items)) |child_idx| {
                if (!try evaluateCompiledResponseMatchWithCache(nodes, child_idx, context, allocator, parse_cache)) return false;
            }
            return true;
        },
        .@"or" => |children| {
            for (children.slice(context.predicates.?.child_indices.items)) |child_idx| {
                if (try evaluateCompiledResponseMatchWithCache(nodes, child_idx, context, allocator, parse_cache)) return true;
            }
            return false;
        },
        .not => |child_idx| !try evaluateCompiledResponseMatchWithCache(nodes, child_idx, context, allocator, parse_cache),
        .rcode => |codes| {
            const header = context.response_header orelse return false;
            const extended_rcode = if (context.response_edns) |opt| opt.extended_rcode else 0;
            return codes.matches(header, context.response_packet, extended_rcode);
        },
        .flags => |flags| {
            const header = context.response_header orelse return false;
            return dns_match.matchResponseFlags(flags, header);
        },
        .exists => |exists_match| matchExists(exists_match, context),
        .answer => |rr_idx| try matchCompiledSection(.answer, &context.predicates.?.rr_matchers.items[rr_idx], context, allocator, parse_cache),
        .authority => |rr_idx| try matchCompiledSection(.authority, &context.predicates.?.rr_matchers.items[rr_idx], context, allocator, parse_cache),
        .additional => |rr_idx| try matchCompiledSection(.additional, &context.predicates.?.rr_matchers.items[rr_idx], context, allocator, parse_cache),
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

fn matchCompiledSection(
    section: packet.response_sections.Section,
    rr_match: *const CompiledRRMatch,
    context: *const ResponseMatchContext,
    allocator: std.mem.Allocator,
    parse_cache: *packet.response_sections.Cache,
) !bool {
    const response_packet = context.response_packet orelse return false;
    const response_header = context.response_header orelse return false;
    // The EDNS/validation scan already checked every record boundary.
    const idx = @backingInt(section);
    if (rr_match.name == null and rr_match.rdata == null and !parse_cache.parsed[idx]) {
        if (parse_cache.offsets[idx]) |start| {
            const end = if (section == .additional) response_packet.len else parse_cache.offsets[@as(usize, idx) + 1];
            if (end) |limit| {
                var pos = start;
                while (pos < limit) {
                    const rr = try packet.wire_scan.scanResourceRecord(response_packet, &pos);
                    if (rr_match.types == null or rr_match.types.?.matches(rr.rtype)) return true;
                }
                return false;
            }
        }
    }
    const section_rrs = try parse_cache.getSection(section, response_packet, response_header);
    if (section_rrs.len == 0) return false;

    for (section_rrs) |*rr| {
        if (try matchCompiledRR(rr, rr_match, context, allocator)) return true;
    }
    return false;
}

fn matchCompiledRR(
    rr: *const packet.DnsResourceRecord,
    rr_match: *const CompiledRRMatch,
    context: *const ResponseMatchContext,
    allocator: std.mem.Allocator,
) !bool {
    if (rr_match.types) |type_set| {
        if (!type_set.matches(rr.rtype)) return false;
    }

    if (rr_match.name) |*name_matcher| {
        const domain_ctx = request_match.DomainValueMatchContext{
            .request_id = context.request_id,
            .resource_manager = context.resource_manager,
            .predicates = context.predicates,
            .scratch = context.scratch,
        };
        if (!try request_match.matchCompiledDomainValue(name_matcher, rr.name, domain_ctx, allocator)) return false;
    }

    if (rr_match.rdata) |*rdata_matcher| {
        if (!try matchCompiledRdata(rr, rdata_matcher, context, allocator)) return false;
    }

    return true;
}

fn matchCompiledRdata(
    rr: *const packet.DnsResourceRecord,
    rdata_matcher: *const CompiledRdataMatcher,
    context: *const ResponseMatchContext,
    allocator: std.mem.Allocator,
) !bool {
    if (rdata_matcher.addr) |*addr_matcher| {
        const ip: ?dns_resolve.IpBytes = if (rr.rtype == QueryType.A.toU16() and rr.rdata.len == 4)
            .{ .ip4 = rr.rdata[0..4].* }
        else if (rr.rtype == QueryType.AAAA.toU16() and rr.rdata.len == 16)
            .{ .ip6 = rr.rdata[0..16].* }
        else
            null;
        if (ip) |bytes| {
            if (addr_matcher.split_ranges != null or addr_matcher.raw_addrs != null) {
                if (request_ip_match.matchCompiledIp(bytes, addr_matcher)) return true;
            }
            if (addr_matcher.resource_names) |names| {
                const resources = context.resource_manager orelse {
                    rules_log.debugWithOptionalId(SCOPE, context.request_id, "资源管理器未初始化，跳过 resource 匹配", .{});
                    return false;
                };
                const bound = if (context.predicates) |store| (if (store.manager == resources) addr_matcher.bound_resources else null) else null;
                if (request_ip_match.matchResources(resources, names, bound, bytes)) return true;
            }
        }
    }

    if (rdata_matcher.domain) |*domain_matcher| {
        const response_packet = context.response_packet orelse return false;
        var buf: [packet.name.MAX_PRESENTATION_BYTES]u8 = undefined;
        const domain = try packet.extractDomainInto(rr, response_packet, &buf);
        if (domain) |d| {
            const domain_ctx = request_match.DomainValueMatchContext{
                .request_id = context.request_id,
                .resource_manager = context.resource_manager,
                .predicates = context.predicates,
                .scratch = context.scratch,
            };
            if (try request_match.matchCompiledDomainValue(domain_matcher, d, domain_ctx, allocator)) return true;
        }
    }

    if (rdata_matcher.text) |*text_matcher| {
        if (rr.rtype == QueryType.TXT.toU16()) {
            if (rr.rdata.len != 0 and rr.rdata[0] == rr.rdata.len - 1) {
                return matchCompiledText(text_matcher, rr.rdata[1..], context);
            }
            const text = try packet.extractTextFromRdata(rr, allocator);
            if (text) |t| {
                defer allocator.free(t);
                if (try matchCompiledText(text_matcher, t, context)) return true;
            }
        }
    }

    return false;
}

fn matchCompiledText(
    text_matcher: *const CompiledTextMatcher,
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

    if (text_matcher.regex_codes) |codes| {
        if (try PatternSet.matchCodes(codes, text, context.scratch orelse return error.UncompiledRegex)) return true;
    }

    return false;
}
