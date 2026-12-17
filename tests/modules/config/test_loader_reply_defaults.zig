// Config loader reply defaults tests.

const std = @import("std");
const wizdns = @import("wizdns");
const tmpdir = @import("../../support/core/tmpdir.zig");

const config = wizdns.config;

fn tmpConfigPath(allocator: std.mem.Allocator, t: *tmpdir.Tmp) ![]u8 {
    return t.pathAlloc(allocator, "config.json");
}

fn firstReplyAnswerTtl(parsed: *const std.json.Parsed(config.types.Config)) u32 {
    const rule = parsed.value.rules[0];
    const resp_rules = rule.response.?;
    const resp_rule = resp_rules[0];
    const act = resp_rule.actions[0];
    return act.reply.answer.?[0].ttl;
}

test "config.loader: reply record ttl defaults to 300" {
    const allocator = std.testing.allocator;

    var t = tmpdir.Tmp.init();
    defer t.deinit();

    // 中文说明：reply 未指定 ttl，RR 也未指定 ttl => 默认 300。
    try tmpdir.writeFile(t.dir(), "config.json",
        \\
        \\{
        \\  "listeners": [
        \\    { "name": "local", "protocol": "udp", "port": 53550, "address": "127.0.0.1" }
        \\  ],
        \\  "upstreams": [
        \\    { "server": { "name": "u1", "address": "127.0.0.1", "protocol": "udp", "port": 53 } }
        \\  ],
        \\  "rules": [
        \\    {
        \\      "name": "r1",
        \\      "request": [
        \\        {
        \\          "match": { "qname": { "full": ["a.test"] } },
        \\          "actions": [ { "forward": { "upstream": "u1" } } ]
        \\        }
        \\      ],
        \\      "response": [
        \\        {
        \\          "match": { "rcode": ["0"] },
        \\          "actions": [
        \\            {
        \\              "reply": {
        \\                "rcode": "0",
        \\                "answer": [
        \\                  { "name": "a.test", "type": "A", "data": "1.2.3.4" }
        \\                ]
        \\              }
        \\            }
        \\          ]
        \\        }
        \\      ]
        \\    }
        \\  ]
        \\}
    );

    const path = try tmpConfigPath(allocator, &t);
    defer allocator.free(path);

    var parsed = try config.loader.load(std.testing.io, allocator, path);
    defer parsed.deinit();

    try std.testing.expectEqual(@as(u32, 300), firstReplyAnswerTtl(&parsed));
}

test "config.loader: reply ttl provides default for records" {
    const allocator = std.testing.allocator;

    var t = tmpdir.Tmp.init();
    defer t.deinit();

    // 中文说明：reply.ttl=600，RR 未指定 ttl => RR.ttl=600。
    try tmpdir.writeFile(t.dir(), "config.json",
        \\
        \\{
        \\  "listeners": [
        \\    { "name": "local", "protocol": "udp", "port": 53551, "address": "127.0.0.1" }
        \\  ],
        \\  "upstreams": [
        \\    { "server": { "name": "u1", "address": "127.0.0.1", "protocol": "udp", "port": 53 } }
        \\  ],
        \\  "rules": [
        \\    {
        \\      "name": "r1",
        \\      "request": [
        \\        {
        \\          "match": { "qname": { "full": ["a.test"] } },
        \\          "actions": [ { "forward": { "upstream": "u1" } } ]
        \\        }
        \\      ],
        \\      "response": [
        \\        {
        \\          "match": { "rcode": ["0"] },
        \\          "actions": [
        \\            {
        \\              "reply": {
        \\                "rcode": "0",
        \\                "ttl": 600,
        \\                "answer": [
        \\                  { "name": "a.test", "type": "A", "data": "1.2.3.4" }
        \\                ]
        \\              }
        \\            }
        \\          ]
        \\        }
        \\      ]
        \\    }
        \\  ]
        \\}
    );

    const path = try tmpConfigPath(allocator, &t);
    defer allocator.free(path);

    var parsed = try config.loader.load(std.testing.io, allocator, path);
    defer parsed.deinit();

    try std.testing.expectEqual(@as(u32, 600), firstReplyAnswerTtl(&parsed));
}

test "config.loader: record ttl overrides reply ttl" {
    const allocator = std.testing.allocator;

    var t = tmpdir.Tmp.init();
    defer t.deinit();

    // 中文说明：reply.ttl=600，但 RR.ttl=10 => 以 RR.ttl 为准。
    try tmpdir.writeFile(t.dir(), "config.json",
        \\
        \\{
        \\  "listeners": [
        \\    { "name": "local", "protocol": "udp", "port": 53552, "address": "127.0.0.1" }
        \\  ],
        \\  "upstreams": [
        \\    { "server": { "name": "u1", "address": "127.0.0.1", "protocol": "udp", "port": 53 } }
        \\  ],
        \\  "rules": [
        \\    {
        \\      "name": "r1",
        \\      "request": [
        \\        {
        \\          "match": { "qname": { "full": ["a.test"] } },
        \\          "actions": [ { "forward": { "upstream": "u1" } } ]
        \\        }
        \\      ],
        \\      "response": [
        \\        {
        \\          "match": { "rcode": ["0"] },
        \\          "actions": [
        \\            {
        \\              "reply": {
        \\                "rcode": "0",
        \\                "ttl": 600,
        \\                "answer": [
        \\                  { "name": "a.test", "type": "A", "ttl": 10, "data": "1.2.3.4" }
        \\                ]
        \\              }
        \\            }
        \\          ]
        \\        }
        \\      ]
        \\    }
        \\  ]
        \\}
    );

    const path = try tmpConfigPath(allocator, &t);
    defer allocator.free(path);

    var parsed = try config.loader.load(std.testing.io, allocator, path);
    defer parsed.deinit();

    try std.testing.expectEqual(@as(u32, 10), firstReplyAnswerTtl(&parsed));
}
