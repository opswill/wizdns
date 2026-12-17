// Config loader listeners doh3 doq tests.

const std = @import("std");
const wizdns = @import("wizdns");
const tmpdir = @import("../../support/core/tmpdir.zig");

const config = wizdns.config;

fn tmpConfigPath(allocator: std.mem.Allocator, t: *tmpdir.Tmp) ![]u8 {
    return t.pathAlloc(allocator, "config.json");
}

test "config.loader: can parse doh h3/doq listeners with tls" {
    const allocator = std.testing.allocator;

    var t = tmpdir.Tmp.init();
    defer t.deinit();

    // 中文说明：这里只验证 loader 能正确解析协议字段与 TLS 字段；
    // 证书文件是否存在由运行时/启动阶段负责（单测不依赖真实文件）。
    try tmpdir.writeFile(t.dir(), "config.json",
        \\
        \\{
        \\  "listeners": [
        \\    {
        \\      "name": "l-doh3",
        \\      "protocol": "doh",
        \\      "port": 54445,
        \\      "address": "127.0.0.1",
        \\      "tls": { "cert_file": "server.crt", "key_file": "server.key", "alpn_protocols": ["h3"] }
        \\    },
        \\    {
        \\      "name": "l-doq",
        \\      "protocol": "doq",
        \\      "port": 54446,
        \\      "address": "127.0.0.1",
        \\      "tls": { "cert_file": "server.crt", "key_file": "server.key" }
        \\    }
        \\  ],
        \\  "upstreams": [
        \\    { "server": { "name": "u1", "address": "127.0.0.1", "protocol": "udp", "port": 53 } }
        \\  ]
        \\}
    );

    const path = try tmpConfigPath(allocator, &t);
    defer allocator.free(path);

    var parsed = try config.loader.load(std.testing.io, allocator, path);
    defer parsed.deinit();

    try std.testing.expectEqual(@as(usize, 2), parsed.value.listeners.len);
    try std.testing.expect(std.mem.eql(u8, parsed.value.listeners[0].protocol, "doh"));
    try std.testing.expect(parsed.value.listeners[0].tls != null);
    try std.testing.expect(std.mem.eql(u8, parsed.value.listeners[1].protocol, "doq"));
    try std.testing.expect(parsed.value.listeners[1].tls != null);
}
