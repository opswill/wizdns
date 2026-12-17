// rules/request_ip_match.zig - request source address matching.

const types = @import("../config/mod.zig").types;
const platform = @import("../platform/mod.zig");
const rules_log = @import("logging.zig");
const IpPrefix = @import("../wire/ip_prefix.zig").IpPrefix;

const dns_resolve = platform.compat.dns_resolve;

const SCOPE = "rules.match.request";

pub fn matchIpAgainstPatterns(ip: dns_resolve.IpBytes, patterns: []const IpPrefix) bool {
    for (patterns) |pattern| {
        if (pattern.matches(ip)) return true;
    }

    return false;
}

pub fn matchSourceAddr(
    matcher: types.AddrMatcher,
    context: anytype,
) bool {
    const src = context.source_addr orelse return false;

    if (matcher.addrs) |patterns| {
        const ip = src.getIpBytes() catch return false;
        if (matchIpAgainstPatterns(ip, patterns)) return true;
    }

    if (matcher.resource) |resource_names| {
        const resources = context.resource_manager orelse {
            rules_log.debugWithOptionalId(SCOPE, context.request_id, "资源管理器未初始化，跳过 resource 匹配", .{});
            return false;
        };
        for (resource_names) |resource_name| {
            if (resources.isAddrInResource(resource_name, src)) return true;
        }
    }

    return false;
}
