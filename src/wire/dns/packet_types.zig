// wire/dns/packet_types.zig - Basic DNS packet header, query, and resource record types.
/// DNS query information (Question section).
pub const DnsQueryInfo = struct {
    name: []u8, // 由调用方负责 free（通常使用 ArenaAllocator）
    qtype: u16,
    class: u16,
};

pub const DnsQueryInfoView = struct {
    name: []const u8,
    qtype: u16,
    class: u16,
};

/// DNS Header 信息（完整解析）
pub const DnsHeader = struct {
    id: u16,
    qr: u1, // 0=query, 1=response
    opcode: u4, // 0=query, 1=iquery, 2=status, 4=notify, 5=update
    aa: u1, // Authoritative Answer
    tc: u1, // Truncation
    rd: u1, // Recursion Desired
    ra: u1, // Recursion Available
    z: u1, // Reserved (must be zero)
    ad: u1, // Authenticated Data (DNSSEC)
    cd: u1, // Checking Disabled (DNSSEC)
    rcode: u4, // Response Code
    qdcount: u16, // Question Count
    ancount: u16, // Answer Count
    nscount: u16, // Authority Count
    arcount: u16, // Additional Count
};

/// DNS 资源记录信息（简化版）
pub const DnsResourceRecord = struct {
    name: []u8, // 由调用方负责 free
    rtype: u16,
    class: u16,
    ttl: u32,
    rdlength: u16,
    rdata: []const u8, // 指向原始包中的数据，不需要 free
};
