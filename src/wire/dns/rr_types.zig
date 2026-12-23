// DNS query and resource record types.

const std = @import("std");

pub const CLASS_IN: u16 = 1;

pub const QueryType = enum(u16) {
    A = 1,
    NS = 2,
    MD = 3,
    MF = 4,
    CNAME = 5,
    SOA = 6,
    MB = 7,
    MG = 8,
    MR = 9,
    NULL = 10,
    WKS = 11,
    PTR = 12,
    HINFO = 13,
    MINFO = 14,
    MX = 15,
    TXT = 16,
    RP = 17,
    AFSDB = 18,
    X25 = 19,
    ISDN = 20,
    RT = 21,
    NSAP = 22,
    NSAP_PTR = 23,
    SIG = 24,
    KEY = 25,
    PX = 26,
    GPOS = 27,
    AAAA = 28,
    LOC = 29,
    NXT = 30,
    EID = 31,
    NIMLOC = 32,
    SRV = 33,
    ATMA = 34,
    NAPTR = 35,
    KX = 36,
    CERT = 37,
    A6 = 38,
    DNAME = 39,
    SINK = 40,
    OPT = 41,
    APL = 42,
    DS = 43,
    SSHFP = 44,
    IPSECKEY = 45,
    RRSIG = 46,
    NSEC = 47,
    DNSKEY = 48,
    DHCID = 49,
    NSEC3 = 50,
    NSEC3PARAM = 51,
    TLSA = 52,
    SMIMEA = 53,
    HIP = 55,
    NINFO = 56,
    RKEY = 57,
    TALINK = 58,
    CDS = 59,
    CDNSKEY = 60,
    OPENPGPKEY = 61,
    CSYNC = 62,
    ZONEMD = 63,
    SVCB = 64,
    HTTPS = 65,
    SPF = 99,
    UINFO = 100,
    UID = 101,
    GID = 102,
    UNSPEC = 103,
    NID = 104,
    L32 = 105,
    L64 = 106,
    LP = 107,
    EUI48 = 108,
    EUI64 = 109,
    TKEY = 249,
    TSIG = 250,
    IXFR = 251,
    AXFR = 252,
    MAILB = 253,
    MAILA = 254,
    ANY = 255,
    URI = 256,
    CAA = 257,
    AVC = 258,
    DOA = 259,
    AMTRELAY = 260,
    TA = 32768,
    DLV = 32769,
    _,

    pub fn fromString(s: []const u8) ?QueryType {
        const trimmed = std.mem.trim(u8, s, " \t\r\n");
        var upper_buf: [64]u8 = undefined;
        if (trimmed.len > upper_buf.len) return null;
        _ = std.ascii.upperString(upper_buf[0..trimmed.len], trimmed);
        const upper = upper_buf[0..trimmed.len];
        if (std.meta.stringToEnum(QueryType, upper)) |known| return known;
        if (std.mem.eql(u8, upper, "*")) return .ANY;
        if (std.mem.eql(u8, upper, "NSAP-PTR")) return .NSAP_PTR;

        if (!std.mem.startsWith(u8, upper, "TYPE") or upper.len == 4) return null;
        for (upper[4..]) |ch| if (!std.ascii.isDigit(ch)) return null;
        const code = std.fmt.parseInt(u16, upper[4..], 10) catch return null;
        return fromU16(code);
    }

    pub fn fromU16(value: u16) QueryType {
        return @fromBackingInt(@intCast(value));
    }

    pub fn toU16(self: QueryType) u16 {
        return @backingInt(self);
    }

    pub fn toString(self: QueryType) []const u8 {
        if (self == .NSAP_PTR) return "NSAP-PTR";
        return std.enums.tagName(QueryType, self) orelse "UNKNOWN";
    }
};

pub fn queryTypeCodeFromString(qtype_str: []const u8) ?u16 {
    return if (QueryType.fromString(qtype_str)) |qtype| qtype.toU16() else null;
}
