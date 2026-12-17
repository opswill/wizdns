// rules/request_match.zig - 请求阶段 match 评估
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

/// continue 标记集合（按请求生命周期累积）
///
/// 说明：mark 字符串来自配置，生命周期由配置持有；这里仅保存切片引用，不做拷贝。
pub const MarkList = std.ArrayList([]const u8);

/// 请求匹配上下文
pub const RequestMatchContext = struct {
    // 通用字段
    listener_name: ?[]const u8 = null,
    request_id: ?[]const u8 = null,
    result_allocator: ?std.mem.Allocator = null,

    // continue 标记集合（用于跨规则跳转后的二次匹配）
    marks: ?*MarkList = null,

    // 资源管理器（用于 resource 匹配）
    resource_manager: ?*ResourceManager = null,
    regex_store: ?*const RegexStore = null,

    // 来源地址（客户端）
    source_addr: ?dns_resolve.Address = null,

    // 请求字段
    query_domain: ?[]const u8 = null, // 查询的域名
    query_domain_lower: ?[]const u8 = null, // 预先规范化的小写域名
    query_type: ?u16 = null, // DNS 查询类型（qtype）

    // DNS 包字段
    request_packet: ?[]const u8 = null, // 原始请求 DNS 包
    request_header: ?packet.DnsHeader = null, // 请求 Header 信息

    // EDNS 字段（请求）
    request_edns: ?edns.EdnsOpt = null, // 请求的 EDNS OPT 记录
};

/// 评估 RequestMatch 条件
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

/// 匹配 listener
fn matchListener(listener_names: []const []const u8, context: *const RequestMatchContext) bool {
    const ctx_listener = context.listener_name orelse return false;
    for (listener_names) |name| {
        if (std.mem.eql(u8, name, ctx_listener)) {
            return true;
        }
    }
    return false;
}

/// 非请求 qname 的域名匹配上下文。
pub const DomainValueMatchContext = struct {
    request_id: ?[]const u8 = null,
    resource_manager: ?*ResourceManager = null,
    regex_store: ?*const RegexStore = null,
};

/// 匹配请求 qname。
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

/// 匹配显式传入的域名值（支持 full/keyword/suffix/prefix/regex/resource）。
pub fn matchDomainValue(
    matcher: *const types.DomainMatcher,
    domain: []const u8,
    context: DomainValueMatchContext,
    allocator: std.mem.Allocator,
) !bool {
    var stack_buf: [packet.name.MAX_WIRE_BYTES]u8 = undefined;
    const ctx_domain = try normalizeDomainForMatch(domain, &stack_buf, allocator);
    defer if (ctx_domain.owned) |owned| allocator.free(owned);

    // full - 完整域名匹配
    if (matcher.full) |domains| {
        for (domains) |d| {
            if (domainEql(d, ctx_domain.value)) return true;
        }
    }

    // keyword - 域名关键字匹配
    if (matcher.keyword) |keywords| {
        for (keywords) |keyword| {
            if (domainContains(ctx_domain.value, keyword)) return true;
        }
    }

    // suffix - 域名后缀匹配
    if (matcher.suffix) |suffixes| {
        for (suffixes) |raw_suffix| {
            const suffix = trimDomainTrailingDot(raw_suffix);
            if (domainEql(suffix, ctx_domain.value)) {
                return true;
            } else if (domainEndsWith(ctx_domain.value, suffix)) {
                const prefix_len = ctx_domain.value.len - suffix.len;

                // 如果 suffix 本身以 '.' 开头（如 ".home"），不需要再检查前一个字符
                if (suffix.len > 0 and suffix[0] == '.') {
                    return true;
                }

                // 否则，检查域名边界（例如 example.com 匹配 com 时，前一个字符必须是 .）
                if (prefix_len > 0 and ctx_domain.value[prefix_len - 1] == '.') {
                    return true;
                }
            }
        }
    }

    // prefix - 域名前缀匹配
    if (matcher.prefix) |prefixes| {
        for (prefixes) |raw_prefix| {
            const prefix = trimDomainTrailingDot(raw_prefix);
            if (domainStartsWith(ctx_domain.value, prefix)) {
                if (prefix.len == ctx_domain.value.len) {
                    return true;
                }
                if (ctx_domain.value.len > prefix.len and ctx_domain.value[prefix.len] == '.') {
                    return true;
                }
            }
        }
    }

    // regex - regular expression match (case-insensitive for DNS domain names)
    if (matcher.regex) |patterns| {
        const regex_store = context.regex_store orelse return error.UncompiledRegex;
        if (try regex_store.domain.matchAny(patterns, ctx_domain.value)) return true;
    }

    // resource - 资源匹配（支持多个资源，OR 逻辑）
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
    var end = domain.len;
    if (end > 1 and domain[end - 1] == '.') end -= 1;

    var has_upper = false;
    for (domain[0..end]) |ch| {
        if (std.ascii.isUpper(ch)) {
            has_upper = true;
            break;
        }
    }
    if (!has_upper) return .{ .value = domain[0..end] };

    if (end <= stack_buf.len) {
        for (domain[0..end], 0..) |ch, idx| {
            stack_buf[idx] = std.ascii.toLower(ch);
        }
        return .{ .value = stack_buf[0..end] };
    }

    const out = try allocator.alloc(u8, end);
    for (domain[0..end], 0..) |ch, idx| {
        out[idx] = std.ascii.toLower(ch);
    }
    return .{ .value = out, .owned = out };
}

fn trimDomainTrailingDot(domain: []const u8) []const u8 {
    if (domain.len > 1 and domain[domain.len - 1] == '.') return domain[0 .. domain.len - 1];
    return domain;
}

fn domainEql(a: []const u8, b: []const u8) bool {
    return std.ascii.eqlIgnoreCase(trimDomainTrailingDot(a), trimDomainTrailingDot(b));
}

fn domainStartsWith(domain: []const u8, prefix: []const u8) bool {
    if (prefix.len > domain.len) return false;
    return std.ascii.eqlIgnoreCase(domain[0..prefix.len], prefix);
}

fn domainEndsWith(domain: []const u8, suffix: []const u8) bool {
    if (suffix.len > domain.len) return false;
    return std.ascii.eqlIgnoreCase(domain[domain.len - suffix.len ..], suffix);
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

/// 匹配查询类型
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

/// 匹配 exists（请求阶段）
fn matchExists(
    exists_match: types.RequestExistsMatch,
    context: *const RequestMatchContext,
) bool {
    if (exists_match.mark) |should_have_mark| {
        const has_mark = if (context.marks) |marks_ptr| marks_ptr.items.len > 0 else false;
        if (has_mark != should_have_mark) return false;
    }

    if (exists_match.edns) |edns_exists| {
        switch (edns_exists) {
            .present => |should_present| {
                const has_edns = context.request_edns != null;
                if (has_edns != should_present) return false;
            },
            .fields => |fields| {
                // 子字段条件隐含 EDNS 必须存在。
                const edns_opt = context.request_edns orelse return false;

                if (fields.ecs) |should_have_ecs| {
                    const has_ecs = edns.hasEdnsOption(&edns_opt, .CLIENT_SUBNET);
                    if (has_ecs != should_have_ecs) return false;
                }

                if (fields.cookie) |should_have_cookie| {
                    const has_cookie = edns.hasEdnsOption(&edns_opt, .COOKIE);
                    if (has_cookie != should_have_cookie) return false;
                }

                if (fields.padding) |should_have_padding| {
                    const has_padding = edns.hasEdnsOption(&edns_opt, .PADDING);
                    if (has_padding != should_have_padding) return false;
                }
            },
        }
    }

    return true;
}

/// 匹配 EDNS 值条件
fn matchEdns(
    edns_match: types.EdnsValueMatch,
    context: *const RequestMatchContext,
) bool {
    const edns_opt = context.request_edns orelse return false;
    const should_have_do = edns_match.dnssec_ok orelse return false;
    return edns_opt.dnssec_ok == should_have_do;
}
