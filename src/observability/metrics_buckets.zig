// observability/metrics_buckets.zig - metrics bucket enums and histogram DTOs

const std = @import("std");
const platform = @import("../platform/mod.zig");
const stream_connection = @import("../runtime/listener/stream_connection.zig");
const wire = @import("../wire/mod.zig");

const dns_resolve = platform.compat.dns_resolve;
const compat_socket = platform.compat.socket;
const dns_transport = wire.dns_transport;
const dns = wire.dns;

pub const TOP_DOMAIN_LIMIT: usize = 50;

pub const DURATION_BUCKETS_MS = [_]u64{ 1, 2, 5, 10, 20, 50, 100, 200, 500, 1000, 2000, 5000, 10000 };
pub const DURATION_BUCKET_COUNT: usize = DURATION_BUCKETS_MS.len + 1;
pub const SIZE_BUCKETS_BYTES = [_]u64{ 64, 128, 256, 512, 1024, 1232, 1500, 2048, 4096, 8192, 16384, 32768 };
pub const SIZE_BUCKET_COUNT: usize = SIZE_BUCKETS_BYTES.len + 1;

pub const ListenerProtocol = enum(u8) {
    udp,
    tcp,
    dot,
    doh,
    doq,
    other,

    pub fn fromString(protocol: []const u8) ListenerProtocol {
        return fromTransport(dns_transport.Protocol.fromString(protocol) orelse return .other);
    }

    pub fn asString(self: ListenerProtocol) []const u8 {
        return switch (self) {
            .udp => dns_transport.Protocol.udp.toString(),
            .tcp => dns_transport.Protocol.tcp.toString(),
            .dot => dns_transport.Protocol.dot.toString(),
            .doh => dns_transport.Protocol.doh.toString(),
            .doq => dns_transport.Protocol.doq.toString(),
            .other => "other",
        };
    }

    fn fromTransport(protocol: dns_transport.Protocol) ListenerProtocol {
        return switch (protocol) {
            .udp => .udp,
            .tcp => .tcp,
            .dot => .dot,
            .doh, .doh1, .doh2, .doh3 => .doh,
            .doq => .doq,
        };
    }
};

pub const AddressFamily = enum(u8) {
    ipv4,
    ipv6,
    unknown,

    pub fn fromAddress(addr: ?dns_resolve.Address) AddressFamily {
        const value = addr orelse return .unknown;
        return switch (value.family()) {
            compat_socket.AF.INET => .ipv4,
            compat_socket.AF.INET6 => .ipv6,
            else => .unknown,
        };
    }

    pub fn asString(self: AddressFamily) []const u8 {
        return switch (self) {
            .ipv4 => "ipv4",
            .ipv6 => "ipv6",
            .unknown => "unknown",
        };
    }
};

pub const QtypeBucket = enum(u8) {
    A,
    AAAA,
    CNAME,
    MX,
    PTR,
    TXT,
    SRV,
    HTTPS,
    OTHER,

    pub fn fromQtype(qtype: u16) QtypeBucket {
        return switch (dns.rr_types.QueryType.fromU16(qtype)) {
            .A => .A,
            .AAAA => .AAAA,
            .CNAME => .CNAME,
            .MX => .MX,
            .PTR => .PTR,
            .TXT => .TXT,
            .SRV => .SRV,
            .HTTPS => .HTTPS,
            else => .OTHER,
        };
    }

    pub fn asString(self: QtypeBucket) []const u8 {
        return switch (self) {
            .A => "A",
            .AAAA => "AAAA",
            .CNAME => "CNAME",
            .MX => "MX",
            .PTR => "PTR",
            .TXT => "TXT",
            .SRV => "SRV",
            .HTTPS => "HTTPS",
            .OTHER => "OTHER",
        };
    }
};

pub const RcodeBucket = enum(u8) {
    NOERROR,
    NXDOMAIN,
    SERVFAIL,
    REFUSED,
    FORMERR,
    OTHER,

    pub fn fromRcode(rcode: u16) RcodeBucket {
        const value = std.math.cast(u8, rcode) orelse return .OTHER;
        const code = dns.rcode.ResponseCode.fromU8(value) orelse return .OTHER;
        return switch (code) {
            .NOERROR => .NOERROR,
            .NXDOMAIN => .NXDOMAIN,
            .SERVFAIL => .SERVFAIL,
            .REFUSED => .REFUSED,
            .FORMERR => .FORMERR,
            else => .OTHER,
        };
    }

    pub fn asString(self: RcodeBucket) []const u8 {
        return switch (self) {
            .NOERROR => dns.rcode.ResponseCode.NOERROR.toString(),
            .NXDOMAIN => dns.rcode.ResponseCode.NXDOMAIN.toString(),
            .SERVFAIL => dns.rcode.ResponseCode.SERVFAIL.toString(),
            .REFUSED => dns.rcode.ResponseCode.REFUSED.toString(),
            .FORMERR => dns.rcode.ResponseCode.FORMERR.toString(),
            .OTHER => "OTHER",
        };
    }
};

pub const ActionKind = enum(u8) {
    forward,
    reject,
    drop,
    reply,
    modify,
    continue_kind,
};

pub const RulePhase = enum(u8) {
    request,
    response,

    pub fn asString(self: RulePhase) []const u8 {
        return switch (self) {
            .request => "request",
            .response => "response",
        };
    }
};

pub const ListenerCloseReason = enum(u8) {
    peer_eof,
    peer_hup,
    timeout,
    queue_full,
    write_error,
    protocol_error,
    internal_error,
    stopping,
    completed,
    other,

    pub fn fromStreamReason(reason: stream_connection.StreamCloseReason) ListenerCloseReason {
        return switch (reason) {
            .peer_eof => .peer_eof,
            .peer_hup => .peer_hup,
            .timeout => .timeout,
            .queue_full => .queue_full,
            .write_error => .write_error,
            .protocol_error => .protocol_error,
            .read_error, .internal_error => .internal_error,
            .stopping => .stopping,
            .completed => .completed,
        };
    }

    pub fn asString(self: ListenerCloseReason) []const u8 {
        return switch (self) {
            .peer_eof => "peer_eof",
            .peer_hup => "peer_hup",
            .timeout => "timeout",
            .queue_full => "queue_full",
            .write_error => "write_error",
            .protocol_error => "protocol_error",
            .internal_error => "internal_error",
            .stopping => "stopping",
            .completed => "completed",
            .other => "other",
        };
    }
};

pub const PROTOCOL_BUCKET_COUNT: usize = @typeInfo(ListenerProtocol).@"enum".field_names.len;
pub const FAMILY_BUCKET_COUNT: usize = @typeInfo(AddressFamily).@"enum".field_names.len;
pub const QTYPE_BUCKET_COUNT: usize = @typeInfo(QtypeBucket).@"enum".field_names.len;
pub const RCODE_BUCKET_COUNT: usize = @typeInfo(RcodeBucket).@"enum".field_names.len;
pub const LISTENER_CLOSE_REASON_BUCKET_COUNT: usize = @typeInfo(ListenerCloseReason).@"enum".field_names.len;

pub const DurationHistogramSnapshot = struct {
    counts: [DURATION_BUCKET_COUNT]u64 = @splat(0),
    sum_ns: u64 = 0,
    count: u64 = 0,
};

pub const SizeHistogramSnapshot = struct {
    counts: [SIZE_BUCKET_COUNT]u64 = @splat(0),
    sum_bytes: u64 = 0,
    count: u64 = 0,
};
