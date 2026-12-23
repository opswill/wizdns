// Test support for scenario fixtures.

const wizdns = @import("wizdns");

const counting_udp = @import("fakes/counting_udp_server.zig");
const dns_packet_asserts = @import("asserts/dns_packet_asserts.zig");
const metrics_asserts = @import("asserts/metrics_asserts.zig");
const http_client = @import("core/http_client.zig");
const dns_helpers = @import("dns/dns_helpers.zig");
const dns_query_client = @import("dns/dns_query_client.zig");

pub const dns = wizdns.wire.dns;
pub const socket = dns_query_client.socket;
pub const net = dns_query_client.net;
pub const dns_resolve = dns_query_client.dns_resolve;
pub const time = dns_query_client.time;

pub const QueryBehavior = counting_udp.QueryBehavior;
pub const CountingUdpServer = counting_udp.CountingUdpServer;

pub const buildDnsQuery = dns_helpers.buildDnsQuery;
pub const queryDnsOverUdpRaw = dns_query_client.queryDnsOverUdpRaw;
pub const queryDnsOverUdp = dns_query_client.queryDnsOverUdp;
pub const expectSingleAAnswer = dns_packet_asserts.expectSingleAAnswer;
pub const extractSingleAnswerIp = dns_packet_asserts.extractSingleAnswerIp;
pub const extractSingleAnswerInfo = dns_packet_asserts.extractSingleAnswerInfo;
pub const httpGet = http_client.httpGet;
pub const findPrometheusMetricValue = metrics_asserts.findPrometheusMetricValue;
