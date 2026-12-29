// DNS wire format exports.

const packet_types = @import("packet_types.zig");
const packet_reader = @import("packet_reader.zig");
const response_builder = @import("response_builder.zig");
const rdata = @import("rdata.zig");
pub const wire_scan = @import("wire_scan.zig");
pub const name = @import("name.zig");
pub const rr_types = @import("rr_types.zig");
pub const rcode = @import("rcode.zig");
pub const response_classify = @import("response_classify.zig");
pub const ip_literal = @import("ip_literal.zig");
pub const framing = @import("framing.zig");
pub const response_validation = @import("response_validation.zig");
pub const address_query = @import("address_query.zig");
pub const response_record = @import("response_record.zig");
pub const response_sections = @import("response_sections.zig");
pub const transaction_id = @import("transaction_id.zig");
pub const query_variant = @import("query_variant.zig");
pub const cache_packet = @import("cache_packet.zig");

pub const builder = @import("packet_builder.zig");

pub const edns = @import("edns/mod.zig");

pub const DnsHeader = packet_types.DnsHeader;
pub const DnsQueryInfo = packet_types.DnsQueryInfo;
pub const DnsQueryInfoView = packet_types.DnsQueryInfoView;
pub const DnsResourceRecord = packet_types.DnsResourceRecord;
pub const ReplyFlags = response_builder.ReplyFlags;

pub const parseHeader = packet_reader.parseHeader;
pub const parseQuery = packet_reader.parseQuery;
pub const parseQueryIntoBuffer = packet_reader.parseQueryIntoBuffer;
pub const parseRequestIntoBuffer = packet_reader.parseRequestIntoBuffer;
pub const parseRequestWithHeaderIntoBuffer = packet_reader.parseRequestWithHeaderIntoBuffer;
pub const ParsedRequestView = packet_reader.ParsedRequestView;
pub const parseResourceRecord = packet_reader.parseResourceRecord;
pub const reconstructName = packet_reader.reconstructName;
pub const reconstructNameInto = wire_scan.reconstructNameInto;
pub const buildRejectResponse = response_builder.buildRejectResponse;
pub const buildHeaderOnlyResponse = response_builder.buildHeaderOnlyResponse;
pub const buildBadVersResponse = response_builder.buildBadVersResponse;
pub const buildHostsResponse = response_builder.buildHostsResponse;
pub const buildHostsResponseWithOptions = response_builder.buildHostsResponseWithOptions;
pub const buildReplyResponse = response_builder.buildReplyResponse;
pub const truncateResponseForUdp = response_builder.truncateResponseForUdp;
pub const extractIpFromRdata = packet_reader.extractIpFromRdata;
pub const extractDomainInto = rdata.extractDomainInto;
pub const extractDomainFromRdata = rdata.extractDomainFromRdata;
pub const extractTextFromRdata = rdata.extractTextFromRdata;
pub const rdataOffsetInPacket = rdata.rdataOffsetInPacket;

pub const DnsPacketBuilder = builder.DnsPacketBuilder;
pub const modifyEdns = builder.modifyEdns;
