// src/wire/dns/response_record.zig - DNS response section record model

const std = @import("std");

pub const Ipv4Address = [4]u8;
pub const Ipv6Address = [16]u8;

/// Zone file 资源记录类型（RFC 1035 及扩展）
pub const ResponseRecordType = enum(u16) {
    A = 1,
    NS = 2,
    CNAME = 5,
    SOA = 6,
    PTR = 12,
    HINFO = 13,
    MX = 15,
    TXT = 16,
    RP = 17,
    AAAA = 28,
    LOC = 29,
    SRV = 33,
    NAPTR = 35,
    CERT = 37,
    DNAME = 39,
    APL = 42,
    DS = 43,
    SSHFP = 44,
    IPSECKEY = 45,
    RRSIG = 46,
    NSEC = 47,
    DNSKEY = 48,
    TLSA = 52,
    SMIMEA = 53,
    CDS = 59,
    CDNSKEY = 60,
    OPENPGPKEY = 61,
    CSYNC = 62,
    HTTPS = 65,
    SVCB = 64,
    CAA = 257,

    pub fn fromUpperString(s: []const u8) ?ResponseRecordType {
        const map = std.StaticStringMap(ResponseRecordType).initComptime(.{
            .{ "A", .A },
            .{ "AAAA", .AAAA },
            .{ "CNAME", .CNAME },
            .{ "MX", .MX },
            .{ "TXT", .TXT },
            .{ "NS", .NS },
            .{ "SOA", .SOA },
            .{ "PTR", .PTR },
            .{ "HINFO", .HINFO },
            .{ "RP", .RP },
            .{ "LOC", .LOC },
            .{ "SRV", .SRV },
            .{ "NAPTR", .NAPTR },
            .{ "CERT", .CERT },
            .{ "DNAME", .DNAME },
            .{ "APL", .APL },
            .{ "DS", .DS },
            .{ "SSHFP", .SSHFP },
            .{ "IPSECKEY", .IPSECKEY },
            .{ "RRSIG", .RRSIG },
            .{ "NSEC", .NSEC },
            .{ "DNSKEY", .DNSKEY },
            .{ "TLSA", .TLSA },
            .{ "SMIMEA", .SMIMEA },
            .{ "CDS", .CDS },
            .{ "CDNSKEY", .CDNSKEY },
            .{ "OPENPGPKEY", .OPENPGPKEY },
            .{ "CSYNC", .CSYNC },
            .{ "HTTPS", .HTTPS },
            .{ "SVCB", .SVCB },
            .{ "CAA", .CAA },
        });

        return map.get(s);
    }

    pub fn fromString(s: []const u8) ?ResponseRecordType {
        var upper_buf: [64]u8 = undefined;
        if (s.len > upper_buf.len) return null;
        _ = std.ascii.upperString(upper_buf[0..s.len], s);
        return fromUpperString(upper_buf[0..s.len]);
    }

    pub fn isReplySupported(self: ResponseRecordType) bool {
        return switch (self) {
            .A, .AAAA, .CNAME, .NS, .PTR, .TXT, .MX, .SOA, .SRV => true,
            else => false,
        };
    }
};

/// Zone file 记录数据（根据记录类型不同）
pub const ResponseRecordData = union(ResponseRecordType) {
    A: Ipv4Address,
    NS: []const u8,
    CNAME: []const u8,
    SOA: struct {
        mname: []const u8,
        rname: []const u8,
        serial: u32,
        refresh: u32,
        retry: u32,
        expire: u32,
        minimum: u32,
    },
    PTR: []const u8,
    HINFO: struct {
        cpu: []const u8,
        os: []const u8,
    },
    MX: struct {
        priority: u16,
        exchange: []const u8,
    },
    TXT: []const u8,
    RP: struct {
        mbox: []const u8,
        txt: []const u8,
    },
    AAAA: Ipv6Address,
    LOC: []const u8,
    SRV: struct {
        priority: u16,
        weight: u16,
        port: u16,
        target: []const u8,
    },
    NAPTR: struct {
        order: u16,
        preference: u16,
        flags: []const u8,
        service: []const u8,
        regexp: []const u8,
        replacement: []const u8,
    },
    CERT: []const u8,
    DNAME: []const u8,
    APL: []const u8,
    DS: struct {
        key_tag: u16,
        algorithm: u8,
        digest_type: u8,
        digest: []const u8,
    },
    SSHFP: struct {
        algorithm: u8,
        fp_type: u8,
        fingerprint: []const u8,
    },
    IPSECKEY: []const u8,
    RRSIG: []const u8,
    NSEC: []const u8,
    DNSKEY: struct {
        flags: u16,
        protocol: u8,
        algorithm: u8,
        public_key: []const u8,
    },
    TLSA: struct {
        usage: u8,
        selector: u8,
        matching_type: u8,
        cert_data: []const u8,
    },
    SMIMEA: struct {
        usage: u8,
        selector: u8,
        matching_type: u8,
        cert_data: []const u8,
    },
    CDS: struct {
        key_tag: u16,
        algorithm: u8,
        digest_type: u8,
        digest: []const u8,
    },
    CDNSKEY: struct {
        flags: u16,
        protocol: u8,
        algorithm: u8,
        public_key: []const u8,
    },
    OPENPGPKEY: []const u8,
    CSYNC: []const u8,
    HTTPS: []const u8,
    SVCB: []const u8,
    CAA: struct {
        flags: u8,
        tag: []const u8,
        value: []const u8,
    },

    /// 释放由 zone-file/resource 解析器拥有的 RDATA 字段。
    /// 注意：配置 parser 中部分 reply RDATA 字符串借用 JSON arena，不应调用该 owned 释放函数。
    pub fn deinitOwned(self: ResponseRecordData, allocator: std.mem.Allocator) void {
        switch (self) {
            .CNAME, .NS, .TXT, .PTR, .DNAME, .LOC, .APL, .IPSECKEY, .RRSIG, .NSEC, .OPENPGPKEY, .CSYNC, .HTTPS, .SVCB, .CERT => |str| allocator.free(str),
            .HINFO => |h| {
                allocator.free(h.cpu);
                allocator.free(h.os);
            },
            .MX => |mx| allocator.free(mx.exchange),
            .RP => |rp| {
                allocator.free(rp.mbox);
                allocator.free(rp.txt);
            },
            .SOA => |soa| {
                allocator.free(soa.mname);
                allocator.free(soa.rname);
            },
            .SRV => |srv| allocator.free(srv.target),
            .NAPTR => |n| {
                allocator.free(n.flags);
                allocator.free(n.service);
                allocator.free(n.regexp);
                allocator.free(n.replacement);
            },
            .DS => |ds| allocator.free(ds.digest),
            .CDS => |cds| allocator.free(cds.digest),
            .SSHFP => |fp| allocator.free(fp.fingerprint),
            .DNSKEY => |key| allocator.free(key.public_key),
            .CDNSKEY => |key| allocator.free(key.public_key),
            .TLSA => |tls| allocator.free(tls.cert_data),
            .SMIMEA => |tls| allocator.free(tls.cert_data),
            .CAA => |caa| {
                allocator.free(caa.tag);
                allocator.free(caa.value);
            },
            else => {},
        }
    }
};

/// Zone file 单条记录
pub const ResponseRecord = struct {
    name: []const u8,
    rtype: ResponseRecordType,
    ttl: u32,
    rdata: ResponseRecordData,

    /// 释放由 zone-file/resource 解析器拥有的记录字段。
    pub fn deinitOwned(self: ResponseRecord, allocator: std.mem.Allocator) void {
        allocator.free(self.name);
        self.rdata.deinitOwned(allocator);
    }
};
