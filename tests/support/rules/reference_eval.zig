// Test-only uncompiled reference evaluator for differential and predicate unit testing.

const std = @import("std");
const wiz = @import("wizdns");
const types = wiz.config.types;
const ti = wiz.internals;
const request_match = ti.rules.request_match;
const response_match = ti.rules.response_match;
const packet = wiz.wire.dns;
const QueryType = packet.rr_types.QueryType;
const dns_resolve = wiz.platform.compat.dns_resolve;

pub fn evaluateRequestMatch(
    match: *const types.RequestMatch,
    context: *const request_match.RequestMatchContext,
    allocator: std.mem.Allocator,
) !bool {
    return switch (match.*) {
        .@"and" => |conditions| {
            for (conditions) |*cond| {
                if (!try evaluateRequestMatch(cond, context, allocator)) return false;
            }
            return true;
        },
        .@"or" => |conditions| {
            for (conditions) |*cond| {
                if (try evaluateRequestMatch(cond, context, allocator)) return true;
            }
            return false;
        },
        .not => |cond| !try evaluateRequestMatch(cond, context, allocator),
        .rcode => |rcodes| {
            const header = context.request_header orelse return false;
            return matchRcodes(rcodes, header, null, 0);
        },
        .flags => |flags| {
            const header = context.request_header orelse return false;
            return matchRequestFlags(flags, header);
        },
        .listener => |listener_names| {
            const ctx_listener = context.listener_name orelse return false;
            for (listener_names) |name| {
                if (std.mem.eql(u8, name, ctx_listener)) return true;
            }
            return false;
        },
        .mark => |expected| {
            const marks_ptr = context.marks orelse return false;
            return marks_ptr.contains(expected);
        },
        .qname => |qname_matcher| try matchQueryDomain(&qname_matcher, context, allocator),
        .qtype => |qtypes| matchesType(qtypes, context.query_type orelse return false),
        .source_addr => |sources| matchSourceAddr(sources, context),
        .exists => |exists_match| {
            if (exists_match.mark) |should_have_mark| {
                const has_mark = if (context.marks) |marks_ptr| marks_ptr.count() != 0 else false;
                if (has_mark != should_have_mark) return false;
            }
            const expected = exists_match.edns orelse return true;
            return matchEdnsExists(expected, context.request_edns);
        },
        .edns => |edns_match| {
            const edns_opt = context.request_edns orelse return false;
            const should_have_do = edns_match.dnssec_ok orelse return false;
            return edns_opt.dnssec_ok == should_have_do;
        },
        .time_range => |ranges| try matchTimeRange(ranges),
    };
}

pub fn matchQueryDomain(
    matcher: *const types.DomainMatcher,
    context: *const request_match.RequestMatchContext,
    allocator: std.mem.Allocator,
) !bool {
    const domain = context.query_domain_lower orelse context.query_domain orelse return false;
    return matchDomainValue(matcher, domain, .{
        .normalized = false,
        .request_id = context.request_id,
        .resource_manager = context.resource_manager,
        .predicates = context.predicates,
        .scratch = context.scratch,
    }, allocator);
}

pub fn matchDomainValue(
    matcher: *const types.DomainMatcher,
    domain: []const u8,
    context: request_match.DomainValueMatchContext,
    allocator: std.mem.Allocator,
) !bool {
    var stack_buf: [packet.name.MAX_WIRE_BYTES]u8 = undefined;
    const trimmed = trimDomainTrailingDot(domain);
    var owned: ?[]u8 = null;
    defer if (owned) |buf| allocator.free(buf);
    const ctx_domain: []const u8 = if (context.normalized) trimmed else blk: {
        for (trimmed) |ch| {
            if (std.ascii.isUpper(ch)) {
                if (trimmed.len <= stack_buf.len) break :blk std.ascii.lowerString(&stack_buf, trimmed);
                const lower = try std.ascii.allocLowerString(allocator, trimmed);
                owned = lower;
                break :blk lower;
            }
        }
        break :blk trimmed;
    };

    if (matcher.full) |values| {
        if (matchesLinearDomains(values, ctx_domain, false)) return true;
    }

    if (matcher.keyword) |keywords| {
        for (keywords) |keyword| {
            if (domainContains(ctx_domain, keyword)) return true;
        }
    }

    if (matcher.suffix) |values| {
        if (matchesLinearDomains(values, ctx_domain, true)) return true;
    }

    if (matcher.prefix) |prefixes| {
        for (prefixes) |raw_prefix| {
            const prefix = trimDomainTrailingDot(raw_prefix);
            if (std.ascii.startsWithIgnoreCase(ctx_domain, prefix)) {
                if (prefix.len == ctx_domain.len) return true;
                if (ctx_domain.len > prefix.len and ctx_domain[prefix.len] == '.') return true;
            }
        }
    }

    if (matcher.regex) |patterns| {
        const pcre2 = wiz.platform.bindings.regex;
        var scratch = try pcre2.MatchScratch.init();
        defer scratch.deinit();
        for (patterns) |pattern| {
            var diag: pcre2.CompileDiagnostic = .{};
            const code = try pcre2.compileDomainCode(pattern, &diag);
            defer pcre2.pcre2_code_free_8(code);
            if (try scratch.match(code, ctx_domain)) return true;
        }
    }

    if (matcher.resource) |resource_names| {
        const resources = context.resource_manager orelse return false;
        for (resource_names) |resource_name| {
            if (try resources.isDomainInResource(resource_name, ctx_domain)) return true;
        }
    }

    return false;
}

pub fn evaluateResponseMatch(
    match: *const types.ResponseMatch,
    context: *const response_match.ResponseMatchContext,
    allocator: std.mem.Allocator,
) !bool {
    var parse_cache = packet.response_sections.Cache.init(allocator);
    defer parse_cache.deinit();
    return evaluateResponseMatchWithCache(match, context, allocator, &parse_cache);
}

pub fn evaluateResponseMatchWithCache(
    match: *const types.ResponseMatch,
    context: *const response_match.ResponseMatchContext,
    allocator: std.mem.Allocator,
    parse_cache: *packet.response_sections.Cache,
) !bool {
    return switch (match.*) {
        .@"and" => |conditions| {
            for (conditions) |*cond| {
                if (!try evaluateResponseMatchWithCache(cond, context, allocator, parse_cache)) return false;
            }
            return true;
        },
        .@"or" => |conditions| {
            for (conditions) |*cond| {
                if (try evaluateResponseMatchWithCache(cond, context, allocator, parse_cache)) return true;
            }
            return false;
        },
        .not => |cond| !try evaluateResponseMatchWithCache(cond, context, allocator, parse_cache),
        .rcode => |rcodes| {
            const header = context.response_header orelse return false;
            const extended_rcode = if (context.response_edns) |opt| opt.extended_rcode else 0;
            return matchRcodes(rcodes, header, context.response_packet, extended_rcode);
        },
        .flags => |flags| {
            const header = context.response_header orelse return false;
            return matchResponseFlags(flags, header);
        },
        .exists => |exists_match| {
            const header = context.response_header orelse return false;
            if (exists_match.answer) |expected| {
                if ((header.ancount > 0) != expected) return false;
            }
            if (exists_match.authority) |expected| {
                if ((header.nscount > 0) != expected) return false;
            }
            if (exists_match.additional) |expected| {
                if ((header.arcount > 0) != expected) return false;
            }
            const expected_edns = exists_match.edns orelse return true;
            return matchEdnsExists(expected_edns, context.response_edns);
        },
        .answer => |rr_match| try matchSection(.answer, &rr_match, context, allocator, parse_cache),
        .authority => |rr_match| try matchSection(.authority, &rr_match, context, allocator, parse_cache),
        .additional => |rr_match| try matchSection(.additional, &rr_match, context, allocator, parse_cache),
    };
}

fn matchSection(
    section: packet.response_sections.Section,
    rr_match: *const types.RRMatch,
    context: *const response_match.ResponseMatchContext,
    allocator: std.mem.Allocator,
    parse_cache: *packet.response_sections.Cache,
) !bool {
    const response_packet = context.response_packet orelse return false;
    const response_header = context.response_header orelse return false;
    const section_rrs = try parse_cache.getSection(section, response_packet, response_header);
    if (section_rrs.len == 0) return false;

    for (section_rrs) |*rr| {
        if (try matchRR(rr, rr_match, context, allocator)) return true;
    }
    return false;
}

fn matchRR(
    rr: *const packet.DnsResourceRecord,
    rr_match: *const types.RRMatch,
    context: *const response_match.ResponseMatchContext,
    allocator: std.mem.Allocator,
) !bool {
    if (rr_match.type) |type_list| {
        if (!matchesType(type_list, rr.rtype)) return false;
    }
    if (rr_match.name) |name_matcher| {
        const domain_ctx = request_match.DomainValueMatchContext{
            .request_id = context.request_id,
            .resource_manager = context.resource_manager,
            .predicates = context.predicates,
            .scratch = context.scratch,
        };
        if (!try matchDomainValue(&name_matcher, rr.name, domain_ctx, allocator)) return false;
    }
    if (rr_match.rdata) |rdata_matcher| {
        if (!try matchRdata(rr, &rdata_matcher, context, allocator)) return false;
    }
    return true;
}

fn matchRdata(
    rr: *const packet.DnsResourceRecord,
    rdata_matcher: *const types.RdataMatcher,
    context: *const response_match.ResponseMatchContext,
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
                for (patterns) |pattern| {
                    if (pattern.matches(bytes)) return true;
                }
            }
            if (addr_matcher.resource) |names| {
                const resources = context.resource_manager orelse return false;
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
        var buf: [packet.name.MAX_WIRE_BYTES]u8 = undefined;
        if (try packet.extractDomainInto(rr, response_packet, &buf)) |d| {
            const domain_ctx = request_match.DomainValueMatchContext{
                .request_id = context.request_id,
                .resource_manager = context.resource_manager,
                .predicates = context.predicates,
                .scratch = context.scratch,
            };
            if (try matchDomainValue(&domain_matcher, d, domain_ctx, allocator)) return true;
        }
    }

    if (rdata_matcher.text) |text_matcher| {
        if (rr.rtype == QueryType.TXT.toU16()) {
            const text = try packet.extractTextFromRdata(rr, allocator);
            if (text) |t| {
                defer allocator.free(t);
                if (try matchText(&text_matcher, t)) return true;
            }
        }
    }
    return false;
}

fn matchText(text_matcher: *const types.TextMatcher, text: []const u8) !bool {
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
        const pcre2 = wiz.platform.bindings.regex;
        var scratch = try pcre2.MatchScratch.init();
        defer scratch.deinit();
        for (patterns) |pattern| {
            var diag: pcre2.CompileDiagnostic = .{};
            const code = try pcre2.compileCode(pattern, &diag);
            defer pcre2.pcre2_code_free_8(code);
            if (try scratch.match(code, text)) return true;
        }
    }
    return false;
}

fn matchSourceAddr(matcher: types.AddrMatcher, context: *const request_match.RequestMatchContext) bool {
    const src = context.source_addr orelse return false;
    if (matcher.addrs) |patterns| {
        const ip = src.getIpBytes() catch return false;
        for (patterns) |pattern| {
            if (pattern.matches(ip)) return true;
        }
    }
    if (matcher.resource) |names| {
        const resources = context.resource_manager orelse return false;
        for (names) |name| {
            if (resources.isAddrInResource(name, src)) return true;
        }
    }
    return false;
}

fn matchRcodes(names: []const []const u8, header: packet.DnsHeader, response: ?[]const u8, extended: u8) bool {
    if (extended != 0) return false;
    for (names) |name| {
        if (std.ascii.eqlIgnoreCase(std.mem.trim(u8, name, " \t\r\n"), "NODATA")) {
            if (packet.response_classify.isNoDataPacket(response orelse continue, extended)) return true;
        } else if (packet.rcode.parseBaseCode(name)) |code| {
            if (header.rcode == code) return true;
        }
    }
    return false;
}

fn matchFlag(expected: ?bool, actual: u1) bool {
    const value = expected orelse return true;
    return actual == @intFromBool(value);
}

fn matchRequestFlags(flags: types.RequestFlags, header: packet.DnsHeader) bool {
    return matchFlag(flags.tc, header.tc) and
        matchFlag(flags.rd, header.rd) and
        matchFlag(flags.ad, header.ad) and
        matchFlag(flags.cd, header.cd);
}

fn matchResponseFlags(flags: types.ResponseFlags, header: packet.DnsHeader) bool {
    return matchFlag(flags.tc, header.tc) and
        matchFlag(flags.ra, header.ra) and
        matchFlag(flags.ad, header.ad) and
        matchFlag(flags.cd, header.cd);
}

fn matchEdnsExists(expected: types.EdnsExists, opt: ?packet.edns.EdnsOpt) bool {
    return switch (expected) {
        .present => |present| (opt != null) == present,
        .fields => |fields| {
            const record = opt orelse return false;
            if (fields.ecs) |ecs| {
                if (packet.edns.hasEdnsOption(&record, .CLIENT_SUBNET) != ecs) return false;
            }
            if (fields.cookie) |cookie| {
                if (packet.edns.hasEdnsOption(&record, .COOKIE) != cookie) return false;
            }
            if (fields.padding) |padding| {
                if (packet.edns.hasEdnsOption(&record, .PADDING) != padding) return false;
            }
            return true;
        },
    };
}

fn matchTimeRange(ranges: []const types.TimeRange) !bool {
    const datetime = wiz.platform.compat.time;
    if (ranges.len == 0) return false;
    const now = datetime.epochSeconds();
    for (ranges) |*range| {
        const local = try range.timezone.localAt(now);
        if (range.date_range) |dr| {
            const current_date = datetime.dateToInt(local.year, local.month, local.day);
            if (current_date < dr.start_date or current_date > dr.end_date) continue;
        }
        if (range.weekdays_mask) |mask| {
            const current_weekday = datetime.getWeekday(local.year, local.month, local.day);
            const bit = @as(u8, 1) << @as(u3, @intCast(current_weekday - 1));
            if ((mask & bit) == 0) continue;
        }
        const current_minutes = @as(u16, local.hour) * 60 + local.minute;
        const hit = if (range.start_minutes > range.end_minutes)
            current_minutes >= range.start_minutes or current_minutes <= range.end_minutes
        else
            current_minutes >= range.start_minutes and current_minutes <= range.end_minutes;
        if (hit) return true;
    }
    return false;
}

fn matchesType(names: []const []const u8, code: u16) bool {
    for (names) |name| {
        if ((packet.rr_types.queryTypeCodeFromString(name) orelse continue) == code) return true;
    }
    return false;
}

fn trimDomainTrailingDot(domain: []const u8) []const u8 {
    if (domain.len > 1 and domain[domain.len - 1] == '.') return domain[0 .. domain.len - 1];
    return domain;
}

fn matchesLinearDomains(values: []const []const u8, domain: []const u8, comptime suffix: bool) bool {
    for (values) |raw| {
        const value = if (suffix) trimDomainTrailingDot(raw) else raw;
        if (std.ascii.eqlIgnoreCase(trimDomainTrailingDot(value), trimDomainTrailingDot(domain))) return true;
        if (suffix and std.ascii.endsWithIgnoreCase(domain, value)) {
            const prefix = domain.len - value.len;
            if ((value.len > 0 and value[0] == '.') or (prefix > 0 and domain[prefix - 1] == '.')) return true;
        }
    }
    return false;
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
