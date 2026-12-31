// rules/request_ip_match.zig - request source address matching.

const types = @import("../config/mod.zig").types;
const platform = @import("../platform/mod.zig");
const rules_log = @import("logging.zig");
const IpPrefix = @import("../wire/ip_prefix.zig").IpPrefix;
const predicates_mod = @import("predicates.zig");
const ipset = @import("../resources/index/ipset_builder.zig");
const ResourceManager = @import("../resources/manager.zig").ResourceManager;
const Resource = @import("../resources/types.zig").Resource;

const dns_resolve = platform.compat.dns_resolve;

const SCOPE = "rules.match.request";

pub fn matchIpAgainstPatterns(ip: dns_resolve.IpBytes, patterns: []const IpPrefix) bool {
    for (patterns) |pattern| {
        if (pattern.matches(ip)) return true;
    }
    return false;
}

pub inline fn matchCompiledIp(ip: dns_resolve.IpBytes, matcher: *const predicates_mod.CompiledAddrMatcher) bool {
    if (matcher.split_ranges) |split| return ipset.contains(split.v4, split.v6, ip);
    if (matcher.raw_addrs) |patterns| return matchIpAgainstPatterns(ip, patterns);
    return false;
}

pub fn matchResources(
    resources: *ResourceManager,
    names: []const []const u8,
    bound: ?[]const ?*Resource,
    ip: ?dns_resolve.IpBytes,
) bool {
    for (names, 0..) |name, i| {
        const resource = (if (bound) |refs| refs[i] else resources.getResource(name)) orelse continue;
        if (@import("../resources/query/snapshot_match.zig").matchIp(resources, resource, ip)) return true;
    }
    return false;
}

pub fn matchCompiledSourceAddr(
    matcher: *const predicates_mod.CompiledAddrMatcher,
    context: *const @import("request_match.zig").RequestMatchContext,
    bound_manager: ?*ResourceManager,
) bool {
    const src = if (context.source_addr) |*addr| addr else return false;
    const ip = src.getIpBytes();

    if (matcher.split_ranges != null or matcher.raw_addrs != null) {
        if (matchCompiledIp(ip catch return false, matcher)) return true;
    }

    if (matcher.resource_names) |resource_names| {
        const resources = context.resource_manager orelse {
            rules_log.debugWithOptionalId(SCOPE, context.request_id, "资源管理器未初始化，跳过 resource 匹配", .{});
            return false;
        };
        const bound = if (bound_manager == resources) matcher.bound_resources else null;
        return matchResources(resources, resource_names, bound, ip catch null);
    }

    return false;
}
