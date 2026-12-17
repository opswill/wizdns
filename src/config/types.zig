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

/// 全局缓存配置。
pub const GlobalCacheConfig = struct {
    refresh_concurrency: ?usize = null,
    packet: ?PacketCacheConfig = null,
    response: ?ResponseCacheConfig = null,
};

/// 全局 Metrics 配置
pub const GlobalMetrics = struct {
    /// 管理端口绑定地址（默认仅本机访问）
    address: []const u8 = "127.0.0.1",

    /// Metrics HTTP 监听端口
    port: u16 = 9153,
};

pub const Global = struct {
    cache: ?GlobalCacheConfig = null,
    // 说明：若不配置 log，则关闭日志（后续运行期间不输出）。
    // log.output: 可选字符串，省略或值为 "console" 表示控制台输出，否则为文件路径
    log: ?GlobalLog = null,
    metrics: ?GlobalMetrics = null,
};

/// 日志轮转配置
pub const GlobalLogRotate = struct {
    /// 单文件最大大小（单位 MB）
    /// 说明：字段名统一为 max_size，语义与历史 max_size_mb 保持一致。
    max_size: ?u64 = null,

    /// 是否按天轮转（本地时区）
    daily: bool = false,

    /// 保留的历史压缩文件数量
    max_files: usize = 7,
};

/// 全局日志配置
pub const GlobalLog = struct {
    /// 日志级别
    level: []const u8,

    /// 日志输出。省略或为 console 表示控制台输出，其它值表示文件路径
    output: ?[]const u8 = null,

    /// 日志轮转配置。只要配置该对象，即视为启用轮转
    rotate: ?GlobalLogRotate = null,
};

/// 资源类型
pub const ResourceType = enum {
    @"inline",
    local,
    remote,
};

/// 资源格式
pub const ResourceFormat = enum {
    hosts,
    domain_list,
    addr_list,
    sing_box,
    adguard,
    zone_file,
};

/// 内联数据源配置
pub const InlineSource = struct {
    data: []const []const u8,
};

/// 本地文件数据源配置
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

/// 数据源配置（union）
pub const ResourceSource = union(ResourceType) {
    @"inline": InlineSource,
    local: LocalSource,
    remote: RemoteSource,
};

/// 资源配置定义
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
    tls: ?ListenerTLSConfig = null, // TLS配置（DoT/DoH/DoQ需要）
    worker_count: ?usize = null, // 单个 listener runtime 的并行度基数
    query_concurrency: ?usize = null, // 单个 listener 全部传输共享的前台查询硬上限
};

/// Listener TLS 配置
pub const ListenerTLSConfig = struct {
    /// 服务端证书文件（PEM）
    cert_file: ?[]const u8 = null,

    /// 服务端私钥文件（PEM）
    key_file: ?[]const u8 = null,

    /// 最低 TLS 版本（"1.2" 或 "1.3"）
    min_version: ?[]const u8 = null,

    /// ALPN 协议列表
    alpn_protocols: ?[]const []const u8 = null,
};

/// TLS/SSL配置
pub const TLSConfig = struct {
    /// 服务器名称（SNI）
    server_name: ?[]const u8 = null,

    /// CA证书文件路径（PEM格式）
    ca_file: ?[]const u8 = null,

    /// CA证书目录
    ca_path: ?[]const u8 = null,

    /// 客户端证书文件（mTLS）
    cert_file: ?[]const u8 = null,

    /// 客户端私钥文件（mTLS）
    key_file: ?[]const u8 = null,

    /// 跳过证书验证（不建议生产启用）
    insecure_skip_verify: bool = false,

    /// 最小TLS版本（"1.2" 或 "1.3"）
    min_version: ?[]const u8 = null,

    /// ALPN协议列表
    alpn_protocols: ?[]const []const u8 = null,
};

/// SOCKS5 代理配置（支持 IP 或域名）
pub const ProxyConfig = struct {
    /// 代理服务器地址（允许 IPv4/IPv6 或域名）
    address: []const u8,

    /// 代理服务器端口
    port: u16,

    /// 用户名（可选，需与 password 成对出现）
    username: ?[]const u8 = null,

    /// 密码（可选，需与 username 成对出现）
    password: ?[]const u8 = null,
};

pub const Upstream = union(enum) {
    server: struct {
        name: []const u8,
        protocol: []const u8, // udp, tcp, dot, doh, doq (upstream-side doh is resolved to h1/h2/h3 by tls.alpn_protocols)
        address: []const u8,
        port: u16,
        tls: ?TLSConfig = null, // TLS配置（DoT/DoH/DoH3/DoQ需要）
        proxy: ?ProxyConfig = null, // SOCKS5 代理配置（可选）
        timeout: ?u32 = null, // 超时时间（毫秒）
        query_concurrency: ?usize = null, // 单个 upstream server 的查询预算基数
    },
    group: struct {
        name: []const u8,
        members: []const []const u8, // 仅允许引用 upstream.server 名称
        strategy: []const u8,
    },
};

/// 时间范围匹配配置（单个时间段）
pub const TimeRange = struct {
    start_minutes: u16,
    end_minutes: u16,

    /// 星期几（1=周一, 7=周日），可选
    weekdays_mask: ?u8 = null,

    /// YYYYMMDD 日期范围。
    date_range: ?struct {
        start_date: u32,
        end_date: u32,
    } = null,

    /// Compiled timezone; caller owns deinit when freeing matches.
    timezone: platform.compat.time.Timezone = .system,
};

/// 域名匹配器（复用于请求和响应）
pub const DomainMatcher = struct {
    full: ?[]const []const u8 = null, // 完整域名匹配
    keyword: ?[]const []const u8 = null, // 域名关键字匹配
    suffix: ?[]const []const u8 = null, // 域名后缀匹配
    prefix: ?[]const []const u8 = null, // 域名前缀匹配
    regex: ?[]const []const u8 = null, // 域名正则表达式匹配
    resource: ?[]const []const u8 = null, // 资源匹配（支持多个资源）
};

/// 地址匹配器（用于 IP 地址匹配）
pub const AddrMatcher = struct {
    addrs: ?[]const ip_prefix.IpPrefix = null, // 配置阶段编译的 IP/CIDR 列表
    resource: ?[]const []const u8 = null, // 资源匹配（支持多个资源）
};

/// 文本匹配器（用于 TXT 记录）
pub const TextMatcher = struct {
    full: ?[]const []const u8 = null, // 完整文本匹配
    keyword: ?[]const []const u8 = null, // 关键字匹配
    regex: ?[]const []const u8 = null, // 正则表达式匹配
};

/// RDATA 匹配器（针对不同类型的 RDATA）
pub const RdataMatcher = struct {
    addr: ?AddrMatcher = null, // IP 地址匹配（A/AAAA）
    domain: ?DomainMatcher = null, // 域名匹配（CNAME/NS/PTR/MX）
    text: ?TextMatcher = null, // 文本匹配（TXT）
};

/// RR (资源记录) 匹配条件
pub const RRMatch = struct {
    type: ?[]const []const u8 = null, // RR 类型（可选）
    name: ?DomainMatcher = null, // owner name 匹配（可选）
    rdata: ?RdataMatcher = null, // RDATA 匹配（可选）
};

/// 响应 Flags 匹配
pub const ResponseFlags = struct {
    tc: ?bool = null, // Truncation
    ra: ?bool = null, // Recursion Available
    ad: ?bool = null, // Authenticated Data
    cd: ?bool = null, // Checking Disabled
};

/// 请求 Flags 匹配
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

/// RequestMatch 条件（请求阶段专用）
pub const RequestMatch = union(enum) {
    // 逻辑操作符
    @"and": []const RequestMatch,
    @"or": []const RequestMatch,
    not: *const RequestMatch,

    // 请求 Header 匹配
    rcode: []const []const u8, // 请求头中的 RCODE
    flags: RequestFlags, // Flags 匹配

    // 请求阶段匹配条件
    listener: []const []const u8,
    mark: []const u8, // continue 动作设置的 mark（用于后续规则匹配）
    qname: DomainMatcher, // 查询域名匹配
    qtype: []const []const u8, // 查询类型匹配
    source_addr: AddrMatcher, // 来源地址匹配（支持 CIDR 和 resource）
    exists: RequestExistsMatch, // 字段存在性匹配
    edns: EdnsValueMatch, // EDNS 值匹配
    time_range: []const TimeRange, // 时间范围匹配
};

/// ResponseMatch 条件（响应阶段专用）
pub const ResponseMatch = union(enum) {
    // 逻辑操作符
    @"and": []const ResponseMatch,
    @"or": []const ResponseMatch,
    not: *const ResponseMatch,

    // 响应 Header 匹配
    rcode: []const []const u8, // 响应码匹配
    flags: ResponseFlags, // Flags 匹配
    exists: ResponseExistsMatch, // 字段存在性匹配

    // Section-based RR 匹配
    answer: RRMatch, // Answer Section
    authority: RRMatch, // Authority Section
    additional: RRMatch, // Additional Section
};

/// EDNS 值匹配（非存在性）
pub const EdnsValueMatch = struct {
    dnssec_ok: ?bool = null, // DO 标志
};

/// 修改动作配置
pub const ModifyAction = struct {
    set: ?ModifySet = null, // 赋值类修改
    remove: ?ModifyRemove = null, // 删除类修改
};

/// modify.set 配置
pub const ModifySet = struct {
    edns: ?EdnsSet = null, // EDNS 赋值
    rdata: ?RdataModify = null, // RDATA 赋值
};

/// modify.set.edns 配置
pub const EdnsSet = struct {
    ecs: ?[]const u8 = null, // 设置 ECS（CIDR 格式字符串）
    // 未来可扩展：cookie, padding, udp_size 等
};

/// modify.remove 配置
/// 当前仅支持 remove: ["edns.ecs"]。
pub const ModifyRemove = struct {
    edns_ecs: bool = false,
};

/// RDATA 修改配置（Phase 1: 仅支持 A/AAAA）
pub const RdataModify = struct {
    addr: ?[]const []const u8 = null, // 修改 A/AAAA 记录的 IP 地址（替换所有匹配的 RR）
    ttl: ?u32 = null, // 可选：覆盖 TTL（保留原值为 null）
};

/// reply 动作配置
///
/// 设计约束（与配置层保持一致）：
/// - 仅支持 object 写法，不接受字符串简写
/// - rcode 必填
/// - sections 中每条 RR 的 name 可省略；省略时默认继承当前 Question 的 qname
/// - 支持 resource（用于 hosts/zone_file 复用大模板）
/// - answer/authority/additional 支持显式构造 RR（当前复用 ZoneRecord 表达）
pub const ReplyAction = struct {
    rcode: []const u8,

    /// 可选：从资源构建响应（目前仅支持 hosts/zone_file）
    resource: ?[]const u8 = null,

    /// 可选：显式构造 sections（RR 可省略 name，运行时默认继承当前 qname）
    answer: ?[]const response_record.ResponseRecord = null,
    authority: ?[]const response_record.ResponseRecord = null,
    additional: ?[]const response_record.ResponseRecord = null,

    /// 可选：默认 TTL（当 RR 未显式指定 ttl 时使用）
    ttl: ?u32 = null,

    /// 可选：响应 flags（未指定则使用默认值：仅保留 RD，其余为 0）
    flags: ?ReplyFlags = null,
};

/// reply 的 flags 配置
pub const ReplyFlags = struct {
    aa: ?bool = null,
    ra: ?bool = null,
    ad: ?bool = null,
    cd: ?bool = null,
};

/// continue 动作配置
///
/// - continue: {}
/// - continue: { mark: "xxx" }
///
/// 说明：mark 用于在后续规则的 request match 中识别本次 continue 的原因/状态。
pub const ContinueAction = struct {
    mark: ?[]const u8 = null,
};

/// Action 类型 - 区分请求阶段和响应阶段
pub const Action = union(enum) {
    // 请求阶段可用的 action
    forward: struct { upstream: []const u8 }, // 转发到上游（终止）
    reply: ReplyAction, // 直接构造/从资源构造响应并回复（终止）
    reject: struct {
        rcode: ?[]const u8 = null, // 可选：指定 RCODE（与 drop 二选一）
        drop: ?bool = null, // 可选：丢弃请求/响应（与 rcode 二选一）
    }, // 拒绝请求/响应（终止）
    modify: ModifyAction, // 修改请求（非终止）
    @"continue": ContinueAction, // 跳出当前规则，继续下一个规则（非终止，可选 mark）

    // 响应阶段可用的 action
    accept: void, // 接受响应（终止）
    // reply, reject, modify 在响应阶段也可用

    /// 检查 action 是否是终止 action
    pub fn isTerminating(self: Action) bool {
        return switch (self) {
            .forward, .reply, .reject, .accept => true,
            .modify, .@"continue" => false,
        };
    }

    /// 检查 action 在请求阶段是否有效
    pub fn isValidInRequest(self: Action) bool {
        return switch (self) {
            .forward, .reply, .reject, .@"continue" => true,
            .modify => |modify| modify.set == null or modify.set.?.rdata == null,
            .accept => false,
        };
    }

    /// 检查 action 在响应阶段是否有效
    pub fn isValidInResponse(self: Action) bool {
        return switch (self) {
            .reply, .reject, .modify, .accept, .@"continue" => true,
            .forward => false,
        };
    }
};

/// 请求阶段规则
pub const RequestRule = struct {
    match: RequestMatch,
    actions: []const Action, // 支持多个 action
};

/// 响应阶段规则
pub const ResponseRule = struct {
    match: ResponseMatch,
    actions: []const Action, // 支持多个 action
};

/// 完整规则定义
pub const Rule = struct {
    name: []const u8,
    request: ?[]const RequestRule = null, // 请求阶段规则（可选，支持多个）
    response: ?[]const ResponseRule = null, // 响应阶段规则（可选，支持多个）
};

pub const Config = struct {
    global: ?Global = null,
    listeners: []const Listener,
    upstreams: []const Upstream,
    default_upstream: ?[]const u8 = null,
    bootstrap_upstream: ?[]const u8 = null,
    rules: []const Rule = &.{},
    resources: []const ResourceConfig = &.{}, // 资源定义
};
