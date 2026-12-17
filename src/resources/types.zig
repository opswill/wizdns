// Resource configuration, parsed snapshot data, and runtime metadata types.
const std = @import("std");
const compat_atomic = @import("../platform/mod.zig").compat.atomic;
const platform = @import("../platform/mod.zig");
const source_duration = @import("source/duration.zig");
const dns_resolve = platform.compat.dns_resolve;

/// Resource source kind.
pub const ResourceType = enum {
    @"inline",
    local,
    remote,
};

/// Supported resource payload formats.
pub const ResourceFormat = enum {
    hosts,
    domain_list,
    addr_list,
    sing_box,
    adguard,
    zone_file,
};

/// Inline resource source configuration.
pub const InlineSource = struct {
    data: []const []const u8,
};

/// Local file resource source configuration.
pub const LocalSource = struct {
    path: []const u8,
    auto_reload: bool = false,
    watch_interval: ?[]const u8 = null,
};

/// Local file identity used for reliable change detection beyond mtime alone.
pub const LocalFileIdentity = struct {
    mtime_ns: i128,
    size: u64,
    inode: std.Io.File.INode,

    pub fn eql(self: LocalFileIdentity, other: LocalFileIdentity) bool {
        return self.mtime_ns == other.mtime_ns and
            self.size == other.size and
            self.inode == other.inode;
    }
};

/// SOCKS5 proxy configuration for remote resource downloads.
pub const RemoteProxyConfig = struct {
    address: []const u8,
    port: u16,
    username: ?[]const u8 = null,
    password: ?[]const u8 = null,
};

/// Remote HTTP(S) resource source configuration.
pub const RemoteSource = struct {
    url: []const u8,
    update_interval: []const u8 = "1d",
    cache_path: ?[]const u8 = null,
    timeout: ?[]const u8 = null,
    retry: u32 = 0,
    proxy: ?RemoteProxyConfig = null,
};

/// Tagged union of resource sources.
pub const ResourceSource = union(ResourceType) {
    @"inline": InlineSource,
    local: LocalSource,
    remote: RemoteSource,
};

/// Resource configuration entry.
pub const ResourceConfig = struct {
    name: []const u8,
    type: ResourceType,
    format: ResourceFormat,
    source: ResourceSource,

    pub fn fromConfig(config: anytype) ResourceConfig {
        return .{
            .name = config.name,
            .type = std.meta.stringToEnum(ResourceType, @tagName(config.type)) orelse unreachable,
            .format = std.meta.stringToEnum(ResourceFormat, @tagName(config.format)) orelse unreachable,
            .source = switch (config.source) {
                .@"inline" => |src| .{ .@"inline" = .{ .data = src.data } },
                .local => |src| .{ .local = .{
                    .path = src.path,
                    .auto_reload = src.auto_reload,
                    .watch_interval = src.watch_interval,
                } },
                .remote => |src| .{ .remote = .{
                    .url = src.url,
                    .update_interval = src.update_interval,
                    .cache_path = src.cache_path,
                    .timeout = src.timeout,
                    .retry = src.retry,
                    .proxy = if (src.proxy) |proxy| .{
                        .address = proxy.address,
                        .port = proxy.port,
                        .username = proxy.username,
                        .password = proxy.password,
                    } else null,
                } },
            },
        };
    }
};

/// Domain entry shared by hosts and compiled regex lists.
pub const DomainEntry = struct {
    domain: []const u8,
    is_regex: bool = false,
    ip: ?[]const u8 = null,
    regex_code: ?*platform.bindings.regex.pcre2_code = null,
};

/// IP range entry decoded from sing-box IPSet.
pub const AddrRange = struct {
    family: u8, // 4=IPv4, 6=IPv6
    from: [16]u8,
    to: [16]u8,
};

pub const AddrRangeV4 = struct {
    from: u32,
    to: u32,
};

pub const AddrRangeV6 = struct {
    from: [16]u8,
    to: [16]u8,
};

pub const SplitAddrRanges = struct {
    v4: []AddrRangeV4,
    v6: []AddrRangeV6,
};

pub fn splitAddrRanges(allocator: std.mem.Allocator, ranges: []const AddrRange) !SplitAddrRanges {
    var v4_count: usize = 0;
    var v6_count: usize = 0;
    for (ranges) |range| {
        if (range.family == 4) {
            if (std.mem.order(u8, range.from[0..4], range.to[0..4]) == .gt) return error.InvalidFormat;
            v4_count += 1;
        } else if (range.family == 6) {
            if (std.mem.order(u8, &range.from, &range.to) == .gt) return error.InvalidFormat;
            v6_count += 1;
        } else {
            return error.InvalidFormat;
        }
    }

    var v4 = try allocator.alloc(AddrRangeV4, v4_count);
    errdefer allocator.free(v4);
    var v6 = try allocator.alloc(AddrRangeV6, v6_count);
    errdefer allocator.free(v6);

    var v4_i: usize = 0;
    var v6_i: usize = 0;
    for (ranges) |range| {
        if (range.family == 4) {
            v4[v4_i] = .{
                .from = bytesToU32(range.from[0..4]),
                .to = bytesToU32(range.to[0..4]),
            };
            v4_i += 1;
        } else {
            v6[v6_i] = .{
                .from = range.from,
                .to = range.to,
            };
            v6_i += 1;
        }
    }

    v4 = try sortAndMergeV4(allocator, v4);
    v6 = try sortAndMergeV6(allocator, v6);
    return .{ .v4 = v4, .v6 = v6 };
}

pub fn sortAndMergeV4(allocator: std.mem.Allocator, ranges: []AddrRangeV4) ![]AddrRangeV4 {
    std.sort.pdq(AddrRangeV4, ranges, {}, struct {
        fn lessThan(_: void, a: AddrRangeV4, b: AddrRangeV4) bool {
            return a.from < b.from or (a.from == b.from and a.to < b.to);
        }
    }.lessThan);
    if (ranges.len < 2) return ranges;

    var merged_len: usize = 1;
    for (ranges[1..]) |range| {
        const last = &ranges[merged_len - 1];
        if (last.to == std.math.maxInt(u32) or range.from <= last.to + 1) {
            last.to = @max(last.to, range.to);
        } else {
            ranges[merged_len] = range;
            merged_len += 1;
        }
    }
    if (merged_len == ranges.len) return ranges;
    const merged = try allocator.dupe(AddrRangeV4, ranges[0..merged_len]);
    allocator.free(ranges);
    return merged;
}

pub fn sortAndMergeV6(allocator: std.mem.Allocator, ranges: []AddrRangeV6) ![]AddrRangeV6 {
    std.sort.pdq(AddrRangeV6, ranges, {}, struct {
        fn lessThan(_: void, a: AddrRangeV6, b: AddrRangeV6) bool {
            const from_order = std.mem.order(u8, &a.from, &b.from);
            return from_order == .lt or (from_order == .eq and std.mem.order(u8, &a.to, &b.to) == .lt);
        }
    }.lessThan);
    if (ranges.len < 2) return ranges;

    var merged_len: usize = 1;
    for (ranges[1..]) |range| {
        const last = &ranges[merged_len - 1];
        const last_to = std.mem.readInt(u128, &last.to, .big);
        const range_from = std.mem.readInt(u128, &range.from, .big);
        if (last_to == std.math.maxInt(u128) or range_from <= last_to + 1) {
            if (std.mem.order(u8, &range.to, &last.to) == .gt) last.to = range.to;
        } else {
            ranges[merged_len] = range;
            merged_len += 1;
        }
    }
    if (merged_len == ranges.len) return ranges;
    const merged = try allocator.dupe(AddrRangeV6, ranges[0..merged_len]);
    allocator.free(ranges);
    return merged;
}

fn bytesToU32(bytes: []const u8) u32 {
    return (@as(u32, bytes[0]) << 24) |
        (@as(u32, bytes[1]) << 16) |
        (@as(u32, bytes[2]) << 8) |
        @as(u32, bytes[3]);
}

pub const SrsLogicalMode = enum(u8) {
    and_mode = 0,
    or_mode = 1,
};

pub const SrsRuleNodeKind = enum {
    default_rule,
    logical_rule,
};

pub const SrsRuleNode = struct {
    kind: SrsRuleNodeKind,
    invert: bool,
    logical_mode: SrsLogicalMode,
    child_start: usize,
    child_len: usize,
    domain_matchers: []@import("query/matcher.zig").DomainMatcher,
    adguard_matchers: []@import("query/matcher.zig").AdGuardMatcher,
    keyword_entries: []const []const u8,
    regex_entries: []DomainEntry,
    addr_ranges_v4: []AddrRangeV4,
    addr_ranges_v6: []AddrRangeV6,
    has_addr_items: bool, // An explicit empty IP set is still an address predicate.
    has_unsupported_items: bool,
};

/// Zone-file records reuse the wire response-section record model.
const dns_response_record = @import("../wire/dns/response_record.zig");
pub const ZoneRecordType = dns_response_record.ResponseRecordType;
pub const ZoneRecordData = dns_response_record.ResponseRecordData;
pub const ZoneRecord = dns_response_record.ResponseRecord;

pub const NameIndex = struct {
    start: usize,
    len: usize,
};

pub const ResourceMemoryBreakdown = struct {
    container_bytes: u64 = 0,
    matcher_core_bytes: u64 = 0,
    matcher_index_bytes: u64 = 0,
    string_bytes: u64 = 0,
    regex_bytes: u64 = 0,
    addr_bytes: u64 = 0,
    rule_bytes: u64 = 0,
    lookup_index_bytes: u64 = 0,

    pub fn total(self: ResourceMemoryBreakdown) u64 {
        return self.container_bytes +
            self.matcher_core_bytes +
            self.matcher_index_bytes +
            self.string_bytes +
            self.regex_bytes +
            self.addr_bytes +
            self.rule_bytes +
            self.lookup_index_bytes;
    }
};

/// 资源数据（内存中的解析结果）
pub const ResourceData = union(enum) {
    hosts: struct {
        entries: []DomainEntry,
        index: std.StringHashMapUnmanaged(NameIndex),
        allocator: std.mem.Allocator,
    },
    sing_box: struct {
        domain_matchers: []@import("query/matcher.zig").DomainMatcher,
        adguard_matchers: []@import("query/matcher.zig").AdGuardMatcher,
        adguard_exclude_matchers: []@import("query/matcher.zig").AdGuardMatcher,
        adguard_important_matchers: []@import("query/matcher.zig").AdGuardMatcher,
        adguard_important_exclude_matchers: []@import("query/matcher.zig").AdGuardMatcher,
        keyword_entries: []const []const u8,
        regex_entries: []DomainEntry,
        adguard_exclude_regex_entries: []DomainEntry,
        adguard_important_regex_entries: []DomainEntry,
        adguard_important_exclude_regex_entries: []DomainEntry,
        addr_ranges_v4: []AddrRangeV4,
        addr_ranges_v6: []AddrRangeV6,
        rules: []SrsRuleNode,
        rule_children: []u32,
        root_rules: []u32,
        allocator: std.mem.Allocator,
    },
    zone_file: struct {
        records: []ZoneRecord,
        index: std.StringHashMapUnmanaged(NameIndex),
        origin: []const u8, // $ORIGIN 值（如 "example.com."）
        default_ttl: u32, // $TTL 值
        allocator: std.mem.Allocator,
    },

    /// 释放资源数据
    pub fn deinit(self: *ResourceData) void {
        switch (self.*) {
            .hosts => |*h| deinitHostsData(h),
            .sing_box => |*s| deinitSingBoxData(s),
            .zone_file => |*zf| deinitZoneFileData(zf),
        }
    }

    /// 统计资源中的逻辑条目数，供 metrics snapshot 使用。
    /// 对复合格式（如 sing-box/adguard）返回各主要条目集合之和，
    /// 便于观察资源规模变化，而不把内部实现细节暴露给上层。
    pub fn entryCount(self: *const ResourceData) u64 {
        return switch (self.*) {
            .hosts => |h| h.entries.len,
            .sing_box => |s| s.domain_matchers.len +
                s.adguard_matchers.len +
                s.adguard_exclude_matchers.len +
                s.adguard_important_matchers.len +
                s.adguard_important_exclude_matchers.len +
                s.keyword_entries.len +
                s.regex_entries.len +
                s.adguard_exclude_regex_entries.len +
                s.adguard_important_regex_entries.len +
                s.adguard_important_exclude_regex_entries.len +
                s.addr_ranges_v4.len +
                s.addr_ranges_v6.len +
                s.rules.len,
            .zone_file => |zf| zf.records.len,
        };
    }

    pub fn estimatedBytes(self: *const ResourceData) u64 {
        return self.estimatedBreakdown().total();
    }

    pub fn estimatedBreakdown(self: *const ResourceData) ResourceMemoryBreakdown {
        var result: ResourceMemoryBreakdown = .{};
        switch (self.*) {
            .hosts => |h| {
                addDomainEntriesBreakdown(&result, h.entries);
                result.lookup_index_bytes += indexBytes(h.index.count());
            },
            .sing_box => |s| {
                addMatcherListBreakdown(&result, s.domain_matchers);
                addMatcherListBreakdown(&result, s.adguard_matchers);
                addMatcherListBreakdown(&result, s.adguard_exclude_matchers);
                addMatcherListBreakdown(&result, s.adguard_important_matchers);
                addMatcherListBreakdown(&result, s.adguard_important_exclude_matchers);
                addStringListBreakdown(&result, s.keyword_entries);
                addDomainEntriesBreakdown(&result, s.regex_entries);
                addDomainEntriesBreakdown(&result, s.adguard_exclude_regex_entries);
                addDomainEntriesBreakdown(&result, s.adguard_important_regex_entries);
                addDomainEntriesBreakdown(&result, s.adguard_important_exclude_regex_entries);
                result.addr_bytes += sliceBytes(s.addr_ranges_v4) + sliceBytes(s.addr_ranges_v6);
                result.rule_bytes += sliceBytes(s.rules) + sliceBytes(s.rule_children) + sliceBytes(s.root_rules);
                for (s.rules) |rule| {
                    addMatcherListBreakdown(&result, rule.domain_matchers);
                    addMatcherListBreakdown(&result, rule.adguard_matchers);
                    addStringListBreakdown(&result, rule.keyword_entries);
                    addDomainEntriesBreakdown(&result, rule.regex_entries);
                    result.addr_bytes += sliceBytes(rule.addr_ranges_v4) + sliceBytes(rule.addr_ranges_v6);
                }
            },
            .zone_file => |zf| {
                result.container_bytes += sliceBytes(zf.records);
                result.lookup_index_bytes += indexBytes(zf.index.count());
                result.string_bytes += zf.origin.len;
                for (zf.records) |record| {
                    result.string_bytes += record.name.len + zoneRdataStringBytes(record.rdata);
                }
            },
        }
        return result;
    }

    fn sliceBytes(items: anytype) u64 {
        return @as(u64, @intCast(@sizeOf(std.meta.Child(@TypeOf(items))) * items.len));
    }

    fn indexBytes(count: usize) u64 {
        return @as(u64, @intCast(count * (@sizeOf([]const u8) + @sizeOf(NameIndex))));
    }

    fn addDomainEntriesBreakdown(result: *ResourceMemoryBreakdown, entries: []const DomainEntry) void {
        result.container_bytes += sliceBytes(entries);
        for (entries) |entry| {
            if (entry.is_regex) {
                result.regex_bytes += entry.domain.len;
            } else {
                result.string_bytes += entry.domain.len;
            }
            if (entry.regex_code) |code| result.regex_bytes += platform.bindings.regex.compiledCodeSize(code);
            if (entry.ip) |ip| result.string_bytes += ip.len;
        }
    }

    fn addStringListBreakdown(result: *ResourceMemoryBreakdown, items: []const []const u8) void {
        result.container_bytes += sliceBytes(items);
        for (items) |item| result.string_bytes += item.len;
    }

    fn addMatcherListBreakdown(result: *ResourceMemoryBreakdown, matchers: anytype) void {
        result.container_bytes += sliceBytes(matchers);
        for (matchers) |matcher| addSuccinctSetBreakdown(result, matcher.set);
    }

    fn addSuccinctSetBreakdown(result: *ResourceMemoryBreakdown, set: anytype) void {
        result.matcher_core_bytes += sliceBytes(set.leaves) +
            sliceBytes(set.label_bitmap) +
            sliceBytes(set.labels);
        result.matcher_index_bytes += sliceBytes(set.ranks) +
            sliceBytes(set.selects);
    }

    fn zoneRdataStringBytes(rdata: ZoneRecordData) u64 {
        return switch (rdata) {
            .CNAME, .NS, .TXT, .PTR, .DNAME, .LOC, .APL, .CERT, .IPSECKEY, .RRSIG, .NSEC, .OPENPGPKEY, .CSYNC, .HTTPS, .SVCB => |value| value.len,
            .HINFO => |value| value.cpu.len + value.os.len,
            .MX => |value| value.exchange.len,
            .RP => |value| value.mbox.len + value.txt.len,
            .SOA => |value| value.mname.len + value.rname.len,
            .SRV => |value| value.target.len,
            .NAPTR => |value| value.flags.len + value.service.len + value.regexp.len + value.replacement.len,
            .DS => |value| value.digest.len,
            .CDS => |value| value.digest.len,
            .SSHFP => |value| value.fingerprint.len,
            .DNSKEY => |value| value.public_key.len,
            .CDNSKEY => |value| value.public_key.len,
            .TLSA => |value| value.cert_data.len,
            .SMIMEA => |value| value.cert_data.len,
            .CAA => |value| value.tag.len + value.value.len,
            .A, .AAAA => 0,
        };
    }

    fn freeRegexDomainEntries(allocator: std.mem.Allocator, entries: []DomainEntry) void {
        const pcre2 = platform.bindings.regex;
        for (entries) |entry| {
            if (entry.regex_code) |code| pcre2.pcre2_code_free_8(code);
            allocator.free(entry.domain);
        }
        allocator.free(entries);
    }

    fn freeMatcherList(allocator: std.mem.Allocator, matchers: anytype) void {
        for (matchers) |*matcher| matcher.deinit(allocator);
        allocator.free(matchers);
    }

    fn deinitHostsData(h: anytype) void {
        const pcre2 = platform.bindings.regex;
        for (h.entries) |entry| {
            h.allocator.free(entry.domain);
            if (entry.ip) |ip| h.allocator.free(ip);
            if (entry.regex_code) |code| pcre2.pcre2_code_free_8(code);
        }
        h.allocator.free(h.entries);
        h.index.deinit(h.allocator);
    }

    fn deinitSingBoxData(s: anytype) void {
        freeMatcherList(s.allocator, s.domain_matchers);
        freeMatcherList(s.allocator, s.adguard_matchers);
        freeMatcherList(s.allocator, s.adguard_exclude_matchers);
        freeMatcherList(s.allocator, s.adguard_important_matchers);
        freeMatcherList(s.allocator, s.adguard_important_exclude_matchers);

        for (s.keyword_entries) |item| s.allocator.free(item);
        s.allocator.free(s.keyword_entries);

        freeRegexDomainEntries(s.allocator, s.regex_entries);
        freeRegexDomainEntries(s.allocator, s.adguard_exclude_regex_entries);
        freeRegexDomainEntries(s.allocator, s.adguard_important_regex_entries);
        freeRegexDomainEntries(s.allocator, s.adguard_important_exclude_regex_entries);
        s.allocator.free(s.addr_ranges_v4);
        s.allocator.free(s.addr_ranges_v6);

        for (s.rules) |*rule| {
            freeMatcherList(s.allocator, rule.domain_matchers);
            freeMatcherList(s.allocator, rule.adguard_matchers);
            for (rule.keyword_entries) |item| s.allocator.free(item);
            s.allocator.free(rule.keyword_entries);
            freeRegexDomainEntries(s.allocator, rule.regex_entries);
            s.allocator.free(rule.addr_ranges_v4);
            s.allocator.free(rule.addr_ranges_v6);
        }
        s.allocator.free(s.rules);
        s.allocator.free(s.rule_children);
        s.allocator.free(s.root_rules);
    }

    fn deinitZoneFileData(zf: anytype) void {
        for (zf.records) |record| {
            record.deinitOwned(zf.allocator);
        }
        zf.allocator.free(zf.records);
        zf.index.deinit(zf.allocator);
        zf.allocator.free(zf.origin);
    }
};

/// Runtime lifecycle state of a managed resource.
pub const ResourceStatus = enum {
    unloaded,
    loading,
    ready,
    error_state,
};

/// Managed resource instance with concurrent snapshot access.
pub const Resource = struct {
    config: ResourceConfig,
    auto_update_interval_seconds: ?i64,
    remote_timeout_ms: ?u64,
    data: ?ResourceData,
    status: ResourceStatus,
    last_error: ?[]const u8,
    last_load_failed: bool,
    last_content_hash: ?u64,
    last_update: i64, // Unix epoch seconds for metrics reporting
    last_check: i64, // Monotonic seconds for scheduling (<= 0 forces immediate check)
    last_source_identity: ?LocalFileIdentity,
    last_snapshot_bytes: u64,
    last_snapshot_breakdown: ResourceMemoryBreakdown,
    last_build_peak_bytes: u64,
    last_reload_overlap_bytes: u64,
    pending_immediate_remote_refresh: bool,
    pending_cache_cleanup: bool = false,
    update_ok_total: compat_atomic.Value(u64),
    update_error_total: compat_atomic.Value(u64),
    mutex: std.Io.RwLock,
    allocator: std.mem.Allocator,

    pub fn init(allocator: std.mem.Allocator, config: ResourceConfig) !*Resource {
        const auto_update_interval_seconds: ?i64 = switch (config.source) {
            .@"inline" => null,
            .local => |source| if (!source.auto_reload)
                null
            else if (source.watch_interval) |interval|
                try source_duration.parseIntervalSeconds(interval)
            else
                60,
            .remote => |source| try source_duration.parseIntervalSeconds(source.update_interval),
        };
        const remote_timeout_ms: ?u64 = switch (config.source) {
            .remote => |source| if (source.timeout) |timeout|
                try source_duration.parseTimeoutMilliseconds(timeout)
            else
                source_duration.DEFAULT_TIMEOUT_MS,
            else => null,
        };
        const resource = try allocator.create(Resource);
        resource.* = .{
            .config = config,
            .auto_update_interval_seconds = auto_update_interval_seconds,
            .remote_timeout_ms = remote_timeout_ms,
            .data = null,
            .status = .unloaded,
            .last_error = null,
            .last_load_failed = false,
            .last_content_hash = null,
            .last_update = 0,
            .last_check = 0,
            .last_source_identity = null,
            .last_snapshot_bytes = 0,
            .last_snapshot_breakdown = .{},
            .last_build_peak_bytes = 0,
            .last_reload_overlap_bytes = 0,
            .pending_immediate_remote_refresh = false,
            .update_ok_total = compat_atomic.Value(u64).init(0),
            .update_error_total = compat_atomic.Value(u64).init(0),
            .mutex = .init,
            .allocator = allocator,
        };
        return resource;
    }

    pub fn deinit(self: *Resource) void {
        if (self.data) |*data| {
            data.deinit();
        }
        if (self.last_error) |err| {
            self.allocator.free(err);
        }
        self.allocator.destroy(self);
    }
};
