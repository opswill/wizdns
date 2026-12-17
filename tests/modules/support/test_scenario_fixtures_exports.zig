// Test support for scenario fixtures exports.

const std = @import("std");
const fixtures = @import("../../support/scenario_fixtures.zig");

test "support.scenario_fixtures: exports dns helpers and metrics parser" {
    // 中文说明：该测试专门验证 support 层暴露的稳定公共 API，
    // 避免只能靠 case 间接发现导出断裂。
    const packet = try fixtures.buildDnsQuery(std.testing.allocator, 0xCAFE, "exports.test", 1);
    defer std.testing.allocator.free(packet);

    const header = try fixtures.dns.parseHeader(packet);
    try std.testing.expectEqual(@as(u16, 0xCAFE), header.id);
    try std.testing.expectEqual(@as(u16, 1), header.qdcount);

    const query = try fixtures.dns.parseQuery(packet, std.testing.allocator);
    defer std.testing.allocator.free(query.name);
    try std.testing.expectEqualStrings("exports.test", query.name);

    const metric_body =
        \\# HELP wizdns_listener_requests_total Total listener requests
        \\wizdns_listener_requests_total{listener="udp-main"} 7
        \\wizdns_listener_requests_total{listener="tcp-main"} 2
        \\
    ;
    try std.testing.expectEqual(@as(?u64, 7), fixtures.findPrometheusMetricValue(metric_body, "wizdns_listener_requests_total", "listener=\"udp-main\""));
    try std.testing.expectEqual(@as(?u64, null), fixtures.findPrometheusMetricValue(metric_body, "wizdns_listener_requests_total", "listener=\"missing\""));

    var upstream = fixtures.CountingUdpServer{};
    try std.testing.expectEqual(@as(u32, 0), upstream.queryCount());
}
