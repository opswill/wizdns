// Configuration schema types, defaults, and config-level helper predicates.

const std = @import("std");
const dns_framing = @import("../wire/dns/framing.zig");
const response_record = @import("../wire/dns/response_record.zig");
const ip_prefix = @import("../wire/ip_prefix.zig");
const platform = @import("../platform/mod.zig");

pub const CACHE_SIZE_UNIT_BYTES: u64 = 1024 * 1024;
pub const MAX_MATCH_DEPTH: u8 = 32;

pub fn isValidLogLevel(s: []const u8) bool {
    return std.mem.eql(u8, s, "debug") or
        std.mem.eql(u8, s, "info") or
        std.mem.eql(u8, s, "warn") or
        std.mem.eql(u8, s, "error") or
        std.mem.eql(u8, s, "err");
}

pub fn isValidUpstreamStrategy(s: []const u8) bool {
    return std.mem.eql(u8, s, "failover") or
        std.mem.eql(u8, s, "round_robin") or
        std.mem.eql(u8, s, "race") or
        std.mem.eql(u8, s, "random") or
        std.mem.eql(u8, s, "qname_hash") or
        std.mem.eql(u8, s, "least_inflight") or
        std.mem.eql(u8, s, "adaptive_score");
}

pub fn isValidTlsMinVersion(s: []const u8) bool {
    return std.mem.eql(u8, s, "1.0") or
        std.mem.eql(u8, s, "1.1") or
        std.mem.eql(u8, s, "1.2") or
        std.mem.eql(u8, s, "1.3");
}

pub fn containsTimeRange(match: RequestMatch) bool {
    return switch (match) {
        .time_range => true,
        .@"and", .@"or" => |children| {
            for (children) |child| {
                if (containsTimeRange(child)) return true;
            }
            return false;
        },
        .not => |child| containsTimeRange(child.*),
        else => false,
    };
}

pub fn cacheSizeToBytes(max_size: u64) !u64 {
    return std.math.mul(u64, max_size, CACHE_SIZE_UNIT_BYTES) catch error.InvalidCacheSize;
}

pub fn cacheSizeLimitBytes(max_size: ?u64) !?u64 {
    const size = max_size orelse return null;
    return try cacheSizeToBytes(size);
}

pub const PacketCacheConfig = struct {
    max_entries: ?usize = null,
    max_size: ?u64 = null,
    max_entry_size: usize = 4096,
    min_ttl: u32 = 0,
    max_ttl: u32 = 86400,
    negative_max_ttl: u32 = 300,
    stale_ttl: ?u32 = null,
    prefetch_threshold: ?f32 = null,
    stale_reply_ttl: u32 = 30,
    refresh_timeout_ms: u32 = 100,
};

pub const ResponseCacheConfig = struct {
    max_entries: ?usize = null,
    max_size: ?u64 = null,
    max_entry_size: usize = dns_framing.MAX_PAYLOAD_BYTES,
    min_ttl: u32 = 0,
    max_ttl: u32 = 86400,
    negative_max_ttl: u32 = 300,
    stale_ttl: ?u32 = null,
    prefetch_threshold: ?f32 = null,
    stale_reply_ttl: u32 = 30,
    refresh_timeout_ms: u32 = 100,
};

pub const GlobalCacheConfig = struct {
    refresh_concurrency: ?usize = null,
    packet: ?PacketCacheConfig = null,
    response: ?ResponseCacheConfig = null,
};

pub const GlobalMetrics = struct {
    address: []const u8 = "127.0.0.1",
    port: u16 = 9153,
};

pub const Global = struct {
    cache: ?GlobalCacheConfig = null,
    log: ?GlobalLog = null,
    metrics: ?GlobalMetrics = null,
};

pub const GlobalLogRotate = struct {
    /// Maximum file size in MB.
    max_size: ?u64 = null,

    /// Rotate on local date changes.
    daily: bool = false,
    max_files: usize = 7,
};

pub const GlobalLog = struct {
    level: []const u8,

    /// Omit or use "console" for console output. Other values specify a file.
    output: ?[]const u8 = null,

    /// Providing this object enables rotation.
    rotate: ?GlobalLogRotate = null,
};

pub const ResourceType = enum {
    @"inline",
    local,
    remote,
};

pub const ResourceFormat = enum {
    hosts,
    domain_list,
    addr_list,
    sing_box,
    adguard,
    zone_file,
};

pub const InlineSource = struct {
    data: []const []const u8,
};

pub const LocalSource = struct {
    path: []const u8,
    auto_reload: bool = false,
    watch_interval: ?[]const u8 = null,
};

/// Remote resource source configuration.
pub const RemoteSource = struct {
    url: []const u8,
    update_interval: []const u8 = "1d",
    cache_path: ?[]const u8 = null,
    timeout: ?[]const u8 = null,
    retry: u32 = 0,
    proxy: ?ProxyConfig = null,
};

pub const ResourceSource = union(ResourceType) {
    @"inline": InlineSource,
    local: LocalSource,
    remote: RemoteSource,
};

pub const ResourceConfig = struct {
    name: []const u8,
    type: ResourceType,
    format: ResourceFormat,
    source: ResourceSource,
};

pub const Listener = struct {
    name: []const u8,
    protocol: []const u8, // udp, tcp, dot, doh, doq (listener-side doh can serve HTTP/1.1 / HTTP/2 / HTTP/3 via tls.alpn_protocols)
    address: []const u8,
    port: u16,
    tls: ?ListenerTLSConfig = null,
    worker_count: ?usize = null,
    query_concurrency: ?usize = null, // Shared across all transports on this listener.
};

pub const ListenerTLSConfig = struct {
    cert_file: ?[]const u8 = null,
    key_file: ?[]const u8 = null,
    min_version: ?[]const u8 = null,
    alpn_protocols: ?[]const []const u8 = null,
};

pub const TLSConfig = struct {
    server_name: ?[]const u8 = null,
    ca_file: ?[]const u8 = null,
    ca_path: ?[]const u8 = null,
    cert_file: ?[]const u8 = null,
    key_file: ?[]const u8 = null,

    /// Disables certificate verification.
    insecure_skip_verify: bool = false,
    min_version: ?[]const u8 = null,
    alpn_protocols: ?[]const []const u8 = null,
};

pub const ProxyConfig = struct {
    address: []const u8,
    port: u16,

    /// Supply both credentials or neither.
    username: ?[]const u8 = null,
    password: ?[]const u8 = null,
};

pub const Upstream = union(enum) {
    server: struct {
        name: []const u8,
        protocol: []const u8, // udp, tcp, dot, doh, doq (upstream-side doh is resolved to h1/h2/h3 by tls.alpn_protocols)
        address: []const u8,
        port: u16,
        tls: ?TLSConfig = null,
        proxy: ?ProxyConfig = null,
        timeout: ?u32 = null, // Milliseconds.
        query_concurrency: ?usize = null,
    },
    group: struct {
        name: []const u8,
        members: []const []const u8, // Only server names are valid here.
        strategy: []const u8,
    },
};

pub const TimeRange = struct {
    start_minutes: u16,
    end_minutes: u16,

    /// Monday is 1 and Sunday is 7.
    weekdays_mask: ?u8 = null,

    /// Dates use YYYYMMDD.
    date_range: ?struct {
        start_date: u32,
        end_date: u32,
    } = null,

    /// Compiled timezone; caller owns deinit when freeing matches.
    timezone: platform.compat.time.Timezone = .system,
};

pub const DomainMatcher = struct {
    full: ?[]const []const u8 = null,
    keyword: ?[]const []const u8 = null,
    suffix: ?[]const []const u8 = null,
    prefix: ?[]const []const u8 = null,
    regex: ?[]const []const u8 = null,
    resource: ?[]const []const u8 = null,
};

pub const AddrMatcher = struct {
    addrs: ?[]const ip_prefix.IpPrefix = null,
    resource: ?[]const []const u8 = null,
};

pub const TextMatcher = struct {
    full: ?[]const []const u8 = null,
    keyword: ?[]const []const u8 = null,
    regex: ?[]const []const u8 = null,
};

pub const RdataMatcher = struct {
    addr: ?AddrMatcher = null,
    domain: ?DomainMatcher = null,
    text: ?TextMatcher = null,
};

pub const RRMatch = struct {
    type: ?[]const []const u8 = null,
    name: ?DomainMatcher = null,
    rdata: ?RdataMatcher = null,
};

pub const ResponseFlags = struct {
    tc: ?bool = null, // Truncation
    ra: ?bool = null, // Recursion Available
    ad: ?bool = null, // Authenticated Data
    cd: ?bool = null, // Checking Disabled
};

pub const RequestFlags = struct {
    tc: ?bool = null, // Truncation
    rd: ?bool = null, // Recursion Desired
    ad: ?bool = null, // Authenticated Data
    cd: ?bool = null, // Checking Disabled
};

/// EDNS option existence subfields shared by request and response matchers.
pub const EdnsExistsFields = struct {
    ecs: ?bool = null,
    cookie: ?bool = null,
    padding: ?bool = null,
};

/// EDNS existence matcher shared by request and response matchers.
pub const EdnsExists = union(enum) {
    present: bool,
    fields: EdnsExistsFields,
};

/// Request-phase existence matcher.
pub const RequestExistsMatch = struct {
    edns: ?EdnsExists = null,
    mark: ?bool = null,
};

/// Response-phase existence matcher.
pub const ResponseExistsMatch = struct {
    answer: ?bool = null,
    authority: ?bool = null,
    additional: ?bool = null,
    edns: ?EdnsExists = null,
};

pub const RequestMatch = union(enum) {
    @"and": []const RequestMatch,
    @"or": []const RequestMatch,
    not: *const RequestMatch,
    rcode: []const []const u8,
    flags: RequestFlags,
    listener: []const []const u8,
    mark: []const u8,
    qname: DomainMatcher,
    qtype: []const []const u8,
    source_addr: AddrMatcher,
    exists: RequestExistsMatch,
    edns: EdnsValueMatch,
    time_range: []const TimeRange,
};

pub const ResponseMatch = union(enum) {
    @"and": []const ResponseMatch,
    @"or": []const ResponseMatch,
    not: *const ResponseMatch,
    rcode: []const []const u8,
    flags: ResponseFlags,
    exists: ResponseExistsMatch,
    answer: RRMatch, // Answer Section
    authority: RRMatch, // Authority Section
    additional: RRMatch, // Additional Section
};

pub const EdnsValueMatch = struct {
    dnssec_ok: ?bool = null,
};

pub const ModifyAction = struct {
    set: ?ModifySet = null,
    remove: ?ModifyRemove = null,
};

pub const ModifySet = struct {
    edns: ?EdnsSet = null,
    rdata: ?RdataModify = null,
};

pub const EdnsSet = struct {
    ecs: ?[]const u8 = null,
};

pub const ModifyRemove = struct {
    edns_ecs: bool = false,
};

pub const RdataModify = struct {
    addr: ?[]const []const u8 = null,
    ttl: ?u32 = null,
};

/// An omitted record name inherits the question name.
pub const ReplyAction = struct {
    rcode: []const u8,
    resource: ?[]const u8 = null,
    answer: ?[]const response_record.ResponseRecord = null,
    authority: ?[]const response_record.ResponseRecord = null,
    additional: ?[]const response_record.ResponseRecord = null,

    /// Used for records without an explicit TTL.
    ttl: ?u32 = null,
    flags: ?ReplyFlags = null,
};

pub const ReplyFlags = struct {
    aa: ?bool = null,
    ra: ?bool = null,
    ad: ?bool = null,
    cd: ?bool = null,
};

pub const ContinueAction = struct {
    mark: ?[]const u8 = null,
};

pub const Action = union(enum) {
    forward: struct { upstream: []const u8 },
    reply: ReplyAction,
    reject: struct {
        rcode: ?[]const u8 = null,
        drop: ?bool = null,
    },
    modify: ModifyAction,
    @"continue": ContinueAction,

    accept: void,

    pub fn isTerminating(self: Action) bool {
        return switch (self) {
            .forward, .reply, .reject, .accept => true,
            .modify, .@"continue" => false,
        };
    }

    pub fn isValidInRequest(self: Action) bool {
        return switch (self) {
            .forward, .reply, .reject, .@"continue" => true,
            .modify => |modify| modify.set == null or modify.set.?.rdata == null,
            .accept => false,
        };
    }

    pub fn isValidInResponse(self: Action) bool {
        return switch (self) {
            .reply, .reject, .modify, .accept, .@"continue" => true,
            .forward => false,
        };
    }
};

pub const RequestRule = struct {
    match: RequestMatch,
    actions: []const Action,
};

pub const ResponseRule = struct {
    match: ResponseMatch,
    actions: []const Action,
};

pub const Rule = struct {
    name: []const u8,
    request: ?[]const RequestRule = null,
    response: ?[]const ResponseRule = null,
};

pub const Config = struct {
    global: ?Global = null,
    listeners: []const Listener,
    upstreams: []const Upstream,
    default_upstream: ?[]const u8 = null,
    bootstrap_upstream: ?[]const u8 = null,
    rules: []const Rule = &.{},
    resources: []const ResourceConfig = &.{},
};
