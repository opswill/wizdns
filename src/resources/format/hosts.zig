// Hosts file format parser and lookup helpers (`IP domain1 domain2 ...`).
const std = @import("std");
const text_validation = @import("text_validation.zig");
const types = @import("../types.zig");
const logger = @import("../../observability/logger.zig");
const platform = @import("../../platform/mod.zig");
const dns = @import("../../wire/dns/mod.zig");
const QueryType = dns.rr_types.QueryType;
const dns_resolve = platform.compat.dns_resolve;

const SCOPE = "resource.format.hosts";

/// 解析 hosts 文件
pub fn parse(
    allocator: std.mem.Allocator,
    content: []const u8,
) !types.ResourceData {
    try text_validation.validateNotJsonFormat(SCOPE, "hosts", "（每行：IP domain）", content);

    var entries = std.ArrayList(types.DomainEntry).empty;
    errdefer {
        for (entries.items) |entry| {
            allocator.free(entry.domain);
            if (entry.ip) |ip| allocator.free(ip);
        }
        entries.deinit(allocator);
    }

    var line_iter = std.mem.splitScalar(u8, content, '\n');
    var line_num: usize = 0;

    while (line_iter.next()) |line_raw| {
        line_num += 1;
        var line = std.mem.trim(u8, line_raw, &std.ascii.whitespace);

        // 跳过空行
        if (line.len == 0) continue;

        // 跳过注释行
        if (line[0] == '#') continue;

        // 移除行内注释
        if (std.mem.findScalar(u8, line, '#')) |comment_pos| {
            line = std.mem.trim(u8, line[0..comment_pos], &std.ascii.whitespace);
        }

        // 解析：IP domain1 domain2 ...（零容忍，失败即报错）
        var parts = std.mem.tokenizeAny(u8, line, &std.ascii.whitespace);
        const ip_str = parts.next() orelse continue;

        // 验证 IP 地址（零容忍）
        _ = dns_resolve.parseIpLiteral(ip_str, 0) catch |err| {
            logger.err(SCOPE, "第 {d} 行：格式错误，'hosts' 要求每行为 'IP domain'，但 IP 地址解析失败：{s} (错误：{})", .{ line_num, ip_str, err });
            return error.InvalidFormat;
        };

        // 解析所有域名
        var domain_count: usize = 0;
        while (parts.next()) |domain_str| {
            _ = dns.name.encodedWireLength(domain_str) catch |err| {
                logger.err(SCOPE, "第 {d} 行：无效的 hosts 域名 '{s}'：{}", .{ line_num, domain_str, err });
                return error.InvalidFormat;
            };
            const domain = try dns.name.normalizeLowerWithoutTrailingDotAlloc(allocator, domain_str);
            errdefer allocator.free(domain);
            const ip_copy = try allocator.dupe(u8, ip_str);
            errdefer allocator.free(ip_copy);

            try entries.append(allocator, .{
                .domain = domain,
                .is_regex = false,
                .ip = ip_copy,
            });
            domain_count += 1;
        }
        if (domain_count == 0) {
            logger.err(SCOPE, "第 {d} 行：hosts 记录缺少域名", .{line_num});
            return error.InvalidFormat;
        }
    }

    logger.info(SCOPE, "解析 hosts 文件完成：{d} 个条目", .{entries.items.len});

    std.sort.pdq(types.DomainEntry, entries.items, {}, struct {
        fn lessThan(_: void, a: types.DomainEntry, b: types.DomainEntry) bool {
            return std.mem.order(u8, a.domain, b.domain) == .lt;
        }
    }.lessThan);

    var index = std.StringHashMapUnmanaged(types.NameIndex){};
    errdefer index.deinit(allocator);

    var run_start: usize = 0;
    while (run_start < entries.items.len) {
        const domain = entries.items[run_start].domain;
        var run_end = run_start + 1;
        while (run_end < entries.items.len and std.mem.eql(u8, entries.items[run_end].domain, domain)) : (run_end += 1) {}

        try index.put(allocator, domain, .{
            .start = run_start,
            .len = run_end - run_start,
        });
        run_start = run_end;
    }

    // 收缩到精确大小，避免内存浪费
    entries.shrinkAndFree(allocator, entries.items.len);

    return types.ResourceData{
        .hosts = .{
            .entries = try entries.toOwnedSlice(allocator),
            .index = index,
            .allocator = allocator,
        },
    };
}

/// 查找域名对应的所有 IP 地址
/// qtype: 可选的查询类型 (1=A, 28=AAAA)，用于过滤 IPv4/IPv6
/// 调用方释放外层切片；IP 字符串借用快照，使用期间须保持资源读锁。
pub fn lookupAll(data: *const types.ResourceData, query_domain: []const u8, qtype: ?u16, allocator: std.mem.Allocator) !?[]const []const u8 {
    if (data.* != .hosts) return null;

    const hosts_data = data.hosts;

    // 转换为小写进行比较
    var domain_lower_buf: [dns.name.MAX_TEXT_BYTES]u8 = undefined;
    const query_lower = dns.name.normalizeLowerWithoutTrailingDotInto(query_domain, &domain_lower_buf) catch return null;

    const index_item = hosts_data.index.get(query_lower) orelse return null;

    var matched_ips = std.ArrayList([]const u8).empty;
    errdefer matched_ips.deinit(allocator);

    const end = index_item.start + index_item.len;
    for (hosts_data.entries[index_item.start..end]) |entry| {
        if (std.mem.eql(u8, entry.domain, query_lower)) {
            const ip_str = entry.ip orelse continue;

            if (qtype) |qt| {
                const want_ipv6 = (qt == QueryType.AAAA.toU16());
                const want_ipv4 = (qt == QueryType.A.toU16());
                if (!want_ipv4 and !want_ipv6) return null;
                const is_ipv6 = std.mem.findScalar(u8, ip_str, ':') != null;
                if (want_ipv6 and !is_ipv6) continue;
                if (want_ipv4 and is_ipv6) continue;
            }

            try matched_ips.append(allocator, ip_str);
        }
    }

    if (matched_ips.items.len == 0) {
        matched_ips.deinit(allocator);
        return null;
    }

    return try matched_ips.toOwnedSlice(allocator);
}

/// 仅判断是否命中（零分配版本）。
pub fn hasMatch(data: *const types.ResourceData, query_domain: []const u8, qtype: ?u16) bool {
    if (data.* != .hosts) return false;

    const hosts_data = data.hosts;

    var domain_lower_buf: [dns.name.MAX_TEXT_BYTES]u8 = undefined;
    const query_lower = dns.name.normalizeLowerWithoutTrailingDotInto(query_domain, &domain_lower_buf) catch return false;

    const index_item = hosts_data.index.get(query_lower) orelse return false;
    const end = index_item.start + index_item.len;
    for (hosts_data.entries[index_item.start..end]) |entry| {
        if (!std.mem.eql(u8, entry.domain, query_lower)) continue;
        const ip_str = entry.ip orelse continue;

        if (qtype) |qt| {
            const want_ipv6 = (qt == QueryType.AAAA.toU16());
            const want_ipv4 = (qt == QueryType.A.toU16());
            if (!want_ipv4 and !want_ipv6) return false;
            const is_ipv6 = std.mem.findScalar(u8, ip_str, ':') != null;
            if (want_ipv6 and !is_ipv6) continue;
            if (want_ipv4 and is_ipv6) continue;
        }

        return true;
    }

    return false;
}
