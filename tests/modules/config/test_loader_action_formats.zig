// Config loader action formats tests.

const std = @import("std");
const wizdns = @import("wizdns");
const tmpdir = @import("../../support/core/tmpdir.zig");

const config = wizdns.config;

fn tmpConfigPath(allocator: std.mem.Allocator, t: *tmpdir.Tmp) ![]u8 {
    return t.pathAlloc(allocator, "config.json");
}

test "config.loader: reject action requires rcode or drop" {
    const allocator = std.testing.allocator;

    var t = tmpdir.Tmp.init();
    defer t.deinit();

    try tmpdir.writeFile(t.dir(), "config.json",
        \\
        \\{
        \\  "listeners": [
        \\    { "name": "local", "protocol": "udp", "port": 53585, "address": "127.0.0.1" }
        \\  ],
        \\  "upstreams": [
        \\    { "server": { "name": "u1", "address": "127.0.0.1", "protocol": "udp", "port": 53 } }
        \\  ],
        \\  "rules": [
        \\    {
        \\      "name": "r1",
        \\      "request": [
        \\        { "match": { "qname": { "full": ["a.test"] } }, "actions": [ { "reject": {} } ] }
        \\      ]
        \\    }
        \\  ]
        \\}
    );

    const path = try tmpConfigPath(allocator, &t);
    defer allocator.free(path);

    try std.testing.expectError(error.EmptyRejectAction, config.loader.load(std.testing.io, allocator, path));
}

test "config.loader: reject action cannot mix rcode and drop" {
    const allocator = std.testing.allocator;

    var t = tmpdir.Tmp.init();
    defer t.deinit();

    try tmpdir.writeFile(t.dir(), "config.json",
        \\
        \\{
        \\  "listeners": [
        \\    { "name": "local", "protocol": "udp", "port": 53586, "address": "127.0.0.1" }
        \\  ],
        \\  "upstreams": [
        \\    { "server": { "name": "u1", "address": "127.0.0.1", "protocol": "udp", "port": 53 } }
        \\  ],
        \\  "rules": [
        \\    {
        \\      "name": "r1",
        \\      "request": [
        \\        { "match": { "qname": { "full": ["a.test"] } }, "actions": [ { "reject": { "rcode": "3", "drop": true } } ] }
        \\      ]
        \\    }
        \\  ]
        \\}
    );

    const path = try tmpConfigPath(allocator, &t);
    defer allocator.free(path);

    try std.testing.expectError(error.ConflictingRejectOptions, config.loader.load(std.testing.io, allocator, path));
}

test "config.loader: reject drop must be true" {
    const allocator = std.testing.allocator;

    var t = tmpdir.Tmp.init();
    defer t.deinit();

    try tmpdir.writeFile(t.dir(), "config.json",
        \\
        \\{
        \\  "listeners": [
        \\    { "name": "local", "protocol": "udp", "port": 53586, "address": "127.0.0.1" }
        \\  ],
        \\  "upstreams": [
        \\    { "server": { "name": "u1", "address": "127.0.0.1", "protocol": "udp", "port": 53 } }
        \\  ],
        \\  "rules": [
        \\    {
        \\      "name": "r1",
        \\      "request": [
        \\        { "match": { "qname": { "full": ["a.test"] } }, "actions": [ { "reject": { "drop": false } } ] }
        \\      ]
        \\    }
        \\  ]
        \\}
    );

    const path = try tmpConfigPath(allocator, &t);
    defer allocator.free(path);

    try std.testing.expectError(error.InvalidRejectDropValue, config.loader.load(std.testing.io, allocator, path));
}

test "config.loader: continue true is rejected" {
    const allocator = std.testing.allocator;

    var t = tmpdir.Tmp.init();
    defer t.deinit();

    try tmpdir.writeFile(t.dir(), "config.json",
        \\
        \\{
        \\  "listeners": [
        \\    { "name": "local", "protocol": "udp", "port": 53587, "address": "127.0.0.1" }
        \\  ],
        \\  "upstreams": [
        \\    { "server": { "name": "u1", "address": "127.0.0.1", "protocol": "udp", "port": 53 } }
        \\  ],
        \\  "rules": [
        \\    {
        \\      "name": "r1",
        \\      "request": [
        \\        { "match": { "qname": { "full": ["a.test"] } }, "actions": [ { "continue": true } ] }
        \\      ]
        \\    }
        \\  ]
        \\}
    );

    const path = try tmpConfigPath(allocator, &t);
    defer allocator.free(path);

    try std.testing.expectError(error.InvalidContinueActionFormat, config.loader.load(std.testing.io, allocator, path));
}

test "config.loader: continue empty object is accepted" {
    const allocator = std.testing.allocator;

    var t = tmpdir.Tmp.init();
    defer t.deinit();

    try tmpdir.writeFile(t.dir(), "config.json",
        \\
        \\{
        \\  "listeners": [
        \\    { "name": "local", "protocol": "udp", "port": 53588, "address": "127.0.0.1" }
        \\  ],
        \\  "upstreams": [
        \\    { "server": { "name": "u1", "address": "127.0.0.1", "protocol": "udp", "port": 53 } }
        \\  ],
        \\  "rules": [
        \\    {
        \\      "name": "r1",
        \\      "request": [
        \\        { "match": { "qname": { "full": ["a.test"] } }, "actions": [ { "continue": {} } ] }
        \\      ]
        \\    }
        \\  ]
        \\}
    );

    const path = try tmpConfigPath(allocator, &t);
    defer allocator.free(path);

    var parsed = try config.loader.load(std.testing.io, allocator, path);
    defer parsed.deinit();

    const actions = parsed.value.rules[0].request.?[0].actions;
    try std.testing.expectEqual(@as(usize, 1), actions.len);
    try std.testing.expect(actions[0] == .@"continue");
    try std.testing.expect(actions[0].@"continue".mark == null);
}

test "config.loader: accept true is rejected" {
    const allocator = std.testing.allocator;

    var t = tmpdir.Tmp.init();
    defer t.deinit();

    try tmpdir.writeFile(t.dir(), "config.json",
        \\
        \\{
        \\  "listeners": [
        \\    { "name": "local", "protocol": "udp", "port": 53589, "address": "127.0.0.1" }
        \\  ],
        \\  "upstreams": [
        \\    { "server": { "name": "u1", "address": "127.0.0.1", "protocol": "udp", "port": 53 } }
        \\  ],
        \\  "rules": [
        \\    {
        \\      "name": "r1",
        \\      "request": [
        \\        { "match": { "qname": { "full": ["a.test"] } }, "actions": [ { "forward": { "upstream": "u1" } } ] }
        \\      ],
        \\      "response": [
        \\        { "match": { "rcode": ["0"] }, "actions": [ { "accept": true } ] }
        \\      ]
        \\    }
        \\  ]
        \\}
    );

    const path = try tmpConfigPath(allocator, &t);
    defer allocator.free(path);

    try std.testing.expectError(error.InvalidAcceptActionFormat, config.loader.load(std.testing.io, allocator, path));
}

test "config.loader: accept object must be empty" {
    const allocator = std.testing.allocator;

    var t = tmpdir.Tmp.init();
    defer t.deinit();

    try tmpdir.writeFile(t.dir(), "config.json",
        \\
        \\{
        \\  "listeners": [
        \\    { "name": "local", "protocol": "udp", "port": 53590, "address": "127.0.0.1" }
        \\  ],
        \\  "upstreams": [
        \\    { "server": { "name": "u1", "address": "127.0.0.1", "protocol": "udp", "port": 53 } }
        \\  ],
        \\  "rules": [
        \\    {
        \\      "name": "r1",
        \\      "request": [
        \\        { "match": { "qname": { "full": ["a.test"] } }, "actions": [ { "forward": { "upstream": "u1" } } ] }
        \\      ],
        \\      "response": [
        \\        { "match": { "rcode": ["0"] }, "actions": [ { "accept": { "unexpected": true } } ] }
        \\      ]
        \\    }
        \\  ]
        \\}
    );

    const path = try tmpConfigPath(allocator, &t);
    defer allocator.free(path);

    try std.testing.expectError(error.InvalidAcceptActionFormat, config.loader.load(std.testing.io, allocator, path));
}

test "config.loader: modify must be object" {
    const allocator = std.testing.allocator;

    var t = tmpdir.Tmp.init();
    defer t.deinit();

    try tmpdir.writeFile(t.dir(), "config.json",
        \\
        \\{
        \\  "listeners": [
        \\    { "name": "local", "protocol": "udp", "port": 53591, "address": "127.0.0.1" }
        \\  ],
        \\  "upstreams": [
        \\    { "server": { "name": "u1", "address": "127.0.0.1", "protocol": "udp", "port": 53 } }
        \\  ],
        \\  "rules": [
        \\    {
        \\      "name": "r1",
        \\      "request": [
        \\        { "match": { "qname": { "full": ["a.test"] } }, "actions": [ { "modify": true }, { "forward": { "upstream": "u1" } } ] }
        \\      ]
        \\    }
        \\  ]
        \\}
    );

    const path = try tmpConfigPath(allocator, &t);
    defer allocator.free(path);

    try std.testing.expectError(error.InvalidModifyAction, config.loader.load(std.testing.io, allocator, path));
}

test "config.loader: modify.set.rdata cannot be empty" {
    const allocator = std.testing.allocator;

    var t = tmpdir.Tmp.init();
    defer t.deinit();

    try tmpdir.writeFile(t.dir(), "config.json",
        \\
        \\{
        \\  "listeners": [
        \\    { "name": "local", "protocol": "udp", "port": 53592, "address": "127.0.0.1" }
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
        \\          "actions": [
        \\            { "modify": { "set": { "rdata": {} } } },
        \\            { "forward": { "upstream": "u1" } }
        \\          ]
        \\        }
        \\      ]
        \\    }
        \\  ]
        \\}
    );

    const path = try tmpConfigPath(allocator, &t);
    defer allocator.free(path);

    try std.testing.expectError(error.EmptyRdataModify, config.loader.load(std.testing.io, allocator, path));
}

test "config.loader: modify rejects legacy top-level edns fields" {
    const allocator = std.testing.allocator;

    var t = tmpdir.Tmp.init();
    defer t.deinit();

    try tmpdir.writeFile(t.dir(), "config.json",
        \\
        \\{
        \\  "listeners": [
        \\    { "name": "local", "protocol": "udp", "port": 53593, "address": "127.0.0.1" }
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
        \\          "actions": [
        \\            { "modify": { "edns": { "ecs": "1.2.3.0/24" } } },
        \\            { "forward": { "upstream": "u1" } }
        \\          ]
        \\        }
        \\      ]
        \\    }
        \\  ]
        \\}
    );

    const path = try tmpConfigPath(allocator, &t);
    defer allocator.free(path);

    try std.testing.expectError(error.UnknownConfigField, config.loader.load(std.testing.io, allocator, path));
}

test "config.loader: modify set/remove conflict is rejected" {
    const allocator = std.testing.allocator;

    var t = tmpdir.Tmp.init();
    defer t.deinit();

    try tmpdir.writeFile(t.dir(), "config.json",
        \\
        \\{
        \\  "listeners": [
        \\    { "name": "local", "protocol": "udp", "port": 53594, "address": "127.0.0.1" }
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
        \\          "actions": [
        \\            { "modify": { "set": { "edns": { "ecs": "1.2.3.0/24" } }, "remove": ["edns.ecs"] } },
        \\            { "forward": { "upstream": "u1" } }
        \\          ]
        \\        }
        \\      ]
        \\    }
        \\  ]
        \\}
    );

    const path = try tmpConfigPath(allocator, &t);
    defer allocator.free(path);

    try std.testing.expectError(error.ModifyConflict, config.loader.load(std.testing.io, allocator, path));
}
