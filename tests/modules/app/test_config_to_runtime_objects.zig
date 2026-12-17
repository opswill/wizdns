// App config to runtime objects tests.

const std = @import("std");
const ti = @import("wizdns").internals;

const config = @import("wizdns").config;
const resources_mod = @import("wizdns").resources;
const RuleEngine = @import("wizdns").rules.RuleEngine;
const rules_mod = ti.rules;
const dns = @import("wizdns").wire.dns;
const tmpdir = @import("../../support/core/tmpdir.zig");
const dns_asserts = @import("../../support/asserts/dns_packet_asserts.zig");

fn tmpConfigPath(allocator: std.mem.Allocator, t: *tmpdir.Tmp) ![]u8 {
    return t.pathAlloc(allocator, "config.json");
}

const buildDnsQuery = @import("../../support/dns/dns_helpers.zig").buildDnsQuery;

test "integration: config.loader -> validate -> init ResourceManager/RuleEngine (no network)" {
    const allocator = std.testing.allocator;

    var t = tmpdir.Tmp.init();
    defer t.deinit();

    // 中文说明：该 config 仅用于验证“加载配置→校验→初始化资源与规则引擎”的最小闭环；
    // 不启动 listener、不创建真实 upstream 连接，因此保持不出网且确定性。
    const cfg_json =
        \\{
        \\  "listeners": [
        \\    {"name": "l1", "protocol": "udp", "address": "127.0.0.1", "port": 5353}
        \\  ],
        \\  "upstreams": [
        \\    {"server": {"name": "u1", "protocol": "udp", "address": "127.0.0.1", "port": 53}}
        \\  ],
        \\  "resources": [
        \\    {
        \\      "name": "hosts1",
        \\      "type": "inline",
        \\      "format": "hosts",
        \\      "source": {"data": ["1.2.3.4 a.test"]}
        \\    }
        \\  ],
        \\  "rules": [
        \\    {
        \\      "name": "r1",
        \\      "request": [
        \\        {
        \\          "match": {"qname": {"full": ["a.test"]}},
        \\          "actions": [
        \\            {"reply": {"rcode": "0", "resource": "hosts1"}}
        \\          ]
        \\        }
        \\      ]
        \\    }
        \\  ]
        \\}
    ;

    try tmpdir.writeFile(t.dir(), "config.json", cfg_json);

    const path = try tmpConfigPath(allocator, &t);
    defer allocator.free(path);

    var parsed = try config.loader.load(std.testing.io, allocator, path);
    defer parsed.deinit();

    // 校验配置（纯业务校验，不触网）。
    try config.validator.validate(&parsed.value, allocator);

    const cfg = parsed.value;

    var res_mgr = try resources_mod.ResourceManager.init(std.testing.io, allocator, null);
    defer res_mgr.deinit();

    for (cfg.resources) |res_cfg| {
        try res_mgr.addResource(resources_mod.types.ResourceConfig.fromConfig(res_cfg));
    }

    var engine = try RuleEngine.init(cfg.rules, &res_mgr, allocator);
    defer engine.deinit();

    const q = try buildDnsQuery(allocator, 0xCAFE, "a.test", 1);
    defer allocator.free(q);

    const ctx = rules_mod.request_match.RequestMatchContext{
        .request_id = "cfg1",
        .query_domain = "a.test",
        .query_domain_lower = "a.test",
        .query_type = 1,
        .request_packet = q,
    };

    const res = try engine.evaluateRequest(&ctx);

    try std.testing.expectEqual(@as(?usize, 0), res.matched_rule_index);

    switch (res.action) {
        .reply_response => |pkt| {
            defer allocator.free(pkt);
            const hdr = try dns.parseHeader(pkt);
            try std.testing.expectEqual(@as(u8, 0), hdr.rcode);
            const ip = try dns_asserts.extractSingleAnswerIp(pkt, allocator);
            defer allocator.free(ip);
            try std.testing.expectEqualStrings("1.2.3.4", ip);
        },
        else => return error.UnexpectedActionResult,
    }
}

test "integration: config.loader accept object executes as response accept" {
    const allocator = std.testing.allocator;

    var t = tmpdir.Tmp.init();
    defer t.deinit();

    const cfg_json =
        \\{
        \\  "listeners": [
        \\    {"name": "l1", "protocol": "udp", "address": "127.0.0.1", "port": 5354}
        \\  ],
        \\  "upstreams": [
        \\    {"server": {"name": "u1", "protocol": "udp", "address": "127.0.0.1", "port": 53}}
        \\  ],
        \\  "rules": [
        \\    {
        \\      "name": "r1",
        \\      "request": [
        \\        {
        \\          "match": {"qname": {"full": ["a.test"]}},
        \\          "actions": [{"forward": {"upstream": "u1"}}]
        \\        }
        \\      ],
        \\      "response": [
        \\        {
        \\          "match": {"rcode": ["0"]},
        \\          "actions": [{"accept": {}}]
        \\        },
        \\        {
        \\          "match": {"rcode": ["0", "3"]},
        \\          "actions": [{"reject": {"rcode": "3"}}]
        \\        }
        \\      ]
        \\    }
        \\  ]
        \\}
    ;

    try tmpdir.writeFile(t.dir(), "config.json", cfg_json);

    const path = try tmpConfigPath(allocator, &t);
    defer allocator.free(path);

    var parsed = try config.loader.load(std.testing.io, allocator, path);
    defer parsed.deinit();

    try config.validator.validate(&parsed.value, allocator);

    var engine = try RuleEngine.init(parsed.value.rules, null, allocator);
    defer engine.deinit();

    const q = try buildDnsQuery(allocator, 0xCB00, "a.test", 1);
    defer allocator.free(q);

    const req_ctx = rules_mod.request_match.RequestMatchContext{
        .request_id = "cfg-accept",
        .query_domain = "a.test",
        .query_domain_lower = "a.test",
        .query_type = 1,
        .request_packet = q,
    };

    const req_res = try engine.evaluateRequest(&req_ctx);
    switch (req_res.action) {
        .forward => {},
        else => return error.UnexpectedActionResult,
    }

    const resp = try dns.buildRejectResponse(q, 0, allocator);
    defer allocator.free(resp);
    const hdr = try dns.parseHeader(resp);

    const resp_res = try engine.evaluateResponse(resp, hdr, q, null, req_res.matched_rule_index, allocator);
    try std.testing.expect(resp_res.action == null);
    try std.testing.expect(resp_res.modified_packet == null);
    try std.testing.expect(resp_res.continue_from_index == null);

    const rejected = try dns.buildRejectResponse(q, 3, allocator);
    defer allocator.free(rejected);
    const rejected_result = try engine.evaluateResponse(rejected, try dns.parseHeader(rejected), q, null, req_res.matched_rule_index, allocator);
    try std.testing.expect(rejected_result.action != null);
    try std.testing.expect(rejected_result.action.? == .reject_rcode);
    try std.testing.expectEqual(3, rejected_result.action.?.reject_rcode);
}
