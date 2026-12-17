// Config validator match resources tests.

const std = @import("std");
const wizdns = @import("wizdns");

const config = wizdns.config;

fn minimalListener(port: u16) config.types.Listener {
    return .{ .name = "l1", .protocol = "udp", .address = "127.0.0.1", .port = port, .tls = null };
}

fn upstreamServer(name: []const u8, address: []const u8, port: u16) config.types.Upstream {
    return .{ .server = .{ .name = name, .address = address, .protocol = "udp", .port = port } };
}

fn inlineAddrListResource(name: []const u8) config.types.ResourceConfig {
    // 中文说明：validator 只关心 resource 的“名字是否存在”。
    // 但 resources 本身也有基础校验：inline 数据不能为空，因此这里放一条最小数据。
    return .{
        .name = name,
        .type = .@"inline",
        .format = .addr_list,
        .source = .{ .@"inline" = .{ .data = &[_][]const u8{"127.0.0.1/32"} } },
    };
}

test "config.validator: request qname.resource references missing resource" {
    const allocator = std.testing.allocator;

    const cfg = config.types.Config{
        .listeners = &[_]config.types.Listener{minimalListener(53560)},
        .upstreams = &[_]config.types.Upstream{upstreamServer("u1", "127.0.0.1", 53)},
        .rules = &[_]config.types.Rule{.{
            .name = "r1",
            .request = &[_]config.types.RequestRule{.{
                .match = .{ .qname = .{ .resource = &[_][]const u8{"res_missing"} } },
                .actions = &[_]config.types.Action{.{ .reject = .{ .rcode = "3" } }},
            }},
            .response = null,
        }},
        .resources = &[_]config.types.ResourceConfig{},
        .global = null,
    };

    try std.testing.expectError(error.InvalidResourceReference, config.validator.validate(&cfg, allocator));
}

test "config.validator: request source_addr.resource references missing resource" {
    const allocator = std.testing.allocator;

    const cfg = config.types.Config{
        .listeners = &[_]config.types.Listener{minimalListener(53561)},
        .upstreams = &[_]config.types.Upstream{upstreamServer("u1", "127.0.0.1", 53)},
        .rules = &[_]config.types.Rule{.{
            .name = "r1",
            .request = &[_]config.types.RequestRule{.{
                .match = .{ .source_addr = .{ .resource = &[_][]const u8{"res_missing"} } },
                .actions = &[_]config.types.Action{.{ .reject = .{ .rcode = "3" } }},
            }},
            .response = null,
        }},
        .resources = &[_]config.types.ResourceConfig{},
        .global = null,
    };

    try std.testing.expectError(error.InvalidResourceReference, config.validator.validate(&cfg, allocator));
}

test "config.validator: request match resource exists passes" {
    const allocator = std.testing.allocator;

    const cfg = config.types.Config{
        .listeners = &[_]config.types.Listener{minimalListener(53562)},
        .upstreams = &[_]config.types.Upstream{upstreamServer("u1", "127.0.0.1", 53)},
        .rules = &[_]config.types.Rule{.{
            .name = "r1",
            .request = &[_]config.types.RequestRule{.{
                .match = .{ .source_addr = .{ .resource = &[_][]const u8{"addrlist"} } },
                .actions = &[_]config.types.Action{.{ .reject = .{ .rcode = "3" } }},
            }},
            .response = null,
        }},
        .resources = &[_]config.types.ResourceConfig{inlineAddrListResource("addrlist")},
        .global = null,
    };

    try config.validator.validate(&cfg, allocator);
}

test "config.validator: response RRMatch name.resource references missing resource" {
    const allocator = std.testing.allocator;

    const rule = config.types.Rule{ .name = "r1", .request = &[_]config.types.RequestRule{.{
        .match = .{ .qname = .{ .full = &[_][]const u8{"resp-name.test"} } },
        .actions = &[_]config.types.Action{.{ .reject = .{ .rcode = "3" } }},
    }}, .response = &[_]config.types.ResponseRule{.{
        .match = .{ .answer = .{ .name = .{ .resource = &[_][]const u8{"res_missing"} } } },
        .actions = &[_]config.types.Action{.{ .accept = {} }},
    }} };

    const cfg = config.types.Config{
        .listeners = &[_]config.types.Listener{minimalListener(53563)},
        .upstreams = &[_]config.types.Upstream{upstreamServer("u1", "127.0.0.1", 53)},
        .rules = &[_]config.types.Rule{rule},
        .resources = &[_]config.types.ResourceConfig{},
        .global = null,
    };

    try std.testing.expectError(error.InvalidResourceReference, config.validator.validate(&cfg, allocator));
}

test "config.validator: response RRMatch rdata.addr.resource references missing resource" {
    const allocator = std.testing.allocator;

    const rule = config.types.Rule{ .name = "r1", .request = &[_]config.types.RequestRule{.{
        .match = .{ .qname = .{ .full = &[_][]const u8{"resp-addr.test"} } },
        .actions = &[_]config.types.Action{.{ .reject = .{ .rcode = "3" } }},
    }}, .response = &[_]config.types.ResponseRule{.{
        .match = .{ .answer = .{ .rdata = .{ .addr = .{ .resource = &[_][]const u8{"res_missing"} } } } },
        .actions = &[_]config.types.Action{.{ .accept = {} }},
    }} };

    const cfg = config.types.Config{
        .listeners = &[_]config.types.Listener{minimalListener(53564)},
        .upstreams = &[_]config.types.Upstream{upstreamServer("u1", "127.0.0.1", 53)},
        .rules = &[_]config.types.Rule{rule},
        .resources = &[_]config.types.ResourceConfig{},
        .global = null,
    };

    try std.testing.expectError(error.InvalidResourceReference, config.validator.validate(&cfg, allocator));
}

test "config.validator: response RRMatch rdata.domain.resource references missing resource" {
    const allocator = std.testing.allocator;

    const rule = config.types.Rule{ .name = "r1", .request = &[_]config.types.RequestRule{.{
        .match = .{ .qname = .{ .full = &[_][]const u8{"resp-domain.test"} } },
        .actions = &[_]config.types.Action{.{ .reject = .{ .rcode = "3" } }},
    }}, .response = &[_]config.types.ResponseRule{.{
        .match = .{ .authority = .{ .rdata = .{ .domain = .{ .resource = &[_][]const u8{"res_missing"} } } } },
        .actions = &[_]config.types.Action{.{ .accept = {} }},
    }} };

    const cfg = config.types.Config{
        .listeners = &[_]config.types.Listener{minimalListener(53565)},
        .upstreams = &[_]config.types.Upstream{upstreamServer("u1", "127.0.0.1", 53)},
        .rules = &[_]config.types.Rule{rule},
        .resources = &[_]config.types.ResourceConfig{},
        .global = null,
    };

    try std.testing.expectError(error.InvalidResourceReference, config.validator.validate(&cfg, allocator));
}

test "config.validator: response match nested and/not still validates RRMatch resource" {
    const allocator = std.testing.allocator;

    const domain_res: config.types.ResourceConfig = .{
        .name = "domainlist",
        .type = .@"inline",
        .format = .domain_list,
        .source = .{ .@"inline" = .{ .data = &[_][]const u8{"example.com"} } },
    };
    const m_ok = config.types.ResponseMatch{ .answer = .{ .name = .{ .resource = &[_][]const u8{"domainlist"} } } };
    const m_bad_inner = config.types.ResponseMatch{ .additional = .{ .rdata = .{ .addr = .{ .resource = &[_][]const u8{"res_missing"} } } } };
    const m_bad = config.types.ResponseMatch{ .not = &m_bad_inner };

    const rule = config.types.Rule{ .name = "r1", .request = &[_]config.types.RequestRule{.{
        .match = .{ .qname = .{ .full = &[_][]const u8{"resp-nested.test"} } },
        .actions = &[_]config.types.Action{.{ .reject = .{ .rcode = "3" } }},
    }}, .response = &[_]config.types.ResponseRule{.{
        .match = .{ .@"and" = &[_]config.types.ResponseMatch{ m_ok, m_bad } },
        .actions = &[_]config.types.Action{.{ .accept = {} }},
    }} };

    const cfg = config.types.Config{
        .listeners = &[_]config.types.Listener{minimalListener(53567)},
        .upstreams = &[_]config.types.Upstream{upstreamServer("u1", "127.0.0.1", 53)},
        .rules = &[_]config.types.Rule{rule},
        .resources = &[_]config.types.ResourceConfig{domain_res},
        .global = null,
    };

    try std.testing.expectError(error.InvalidResourceReference, config.validator.validate(&cfg, allocator));
}

test "config.validator: request reply.resource references missing resource" {
    const allocator = std.testing.allocator;

    const rule = config.types.Rule{ .name = "r1", .request = &[_]config.types.RequestRule{.{
        .match = .{ .qname = .{ .full = &[_][]const u8{"a.test"} } },
        .actions = &[_]config.types.Action{.{ .reply = .{ .rcode = "0", .resource = "res_missing" } }},
    }}, .response = null };

    const cfg = config.types.Config{
        .listeners = &[_]config.types.Listener{minimalListener(53568)},
        .upstreams = &[_]config.types.Upstream{upstreamServer("u1", "127.0.0.1", 53)},
        .rules = &[_]config.types.Rule{rule},
        .resources = &[_]config.types.ResourceConfig{},
        .global = null,
    };

    try std.testing.expectError(error.InvalidResourceReference, config.validator.validate(&cfg, allocator));
}

test "config.validator: response reply.resource references missing resource" {
    const allocator = std.testing.allocator;

    const rule = config.types.Rule{ .name = "r1", .request = &[_]config.types.RequestRule{.{
        .match = .{ .qname = .{ .full = &[_][]const u8{"resp-reply.test"} } },
        .actions = &[_]config.types.Action{.{ .reject = .{ .rcode = "3" } }},
    }}, .response = &[_]config.types.ResponseRule{.{
        .match = .{ .rcode = &[_][]const u8{"0"} },
        .actions = &[_]config.types.Action{.{ .reply = .{ .rcode = "0", .resource = "res_missing" } }},
    }} };

    const cfg = config.types.Config{
        .listeners = &[_]config.types.Listener{minimalListener(53569)},
        .upstreams = &[_]config.types.Upstream{upstreamServer("u1", "127.0.0.1", 53)},
        .rules = &[_]config.types.Rule{rule},
        .resources = &[_]config.types.ResourceConfig{},
        .global = null,
    };

    try std.testing.expectError(error.InvalidResourceReference, config.validator.validate(&cfg, allocator));
}

test "config.validator: duplicate resource name is rejected" {
    const allocator = std.testing.allocator;

    const r1 = inlineAddrListResource("dup");
    const r2 = inlineAddrListResource("dup");

    const cfg = config.types.Config{
        .listeners = &[_]config.types.Listener{minimalListener(53570)},
        .upstreams = &[_]config.types.Upstream{upstreamServer("u1", "127.0.0.1", 53)},
        .rules = &[_]config.types.Rule{.{
            .name = "r1",
            .request = &[_]config.types.RequestRule{.{
                .match = .{ .qname = .{ .full = &[_][]const u8{"a.test"} } },
                .actions = &[_]config.types.Action{.{ .reject = .{ .rcode = "3" } }},
            }},
            .response = null,
        }},
        .resources = &[_]config.types.ResourceConfig{ r1, r2 },
        .global = null,
    };

    try std.testing.expectError(error.DuplicateResourceName, config.validator.validate(&cfg, allocator));
}

test "config.validator: inline resource data cannot be empty" {
    const allocator = std.testing.allocator;

    const cfg = config.types.Config{
        .listeners = &[_]config.types.Listener{minimalListener(53582)},
        .upstreams = &[_]config.types.Upstream{upstreamServer("u1", "127.0.0.1", 53)},
        .resources = &[_]config.types.ResourceConfig{.{
            .name = "empty-inline",
            .type = .@"inline",
            .format = .addr_list,
            .source = .{ .@"inline" = .{ .data = &[_][]const u8{} } },
        }},
        .global = null,
    };

    try std.testing.expectError(error.EmptyInlineData, config.validator.validate(&cfg, allocator));
}

test "config.validator: local resource path cannot be empty" {
    const allocator = std.testing.allocator;

    const cfg = config.types.Config{
        .listeners = &[_]config.types.Listener{minimalListener(53583)},
        .upstreams = &[_]config.types.Upstream{upstreamServer("u1", "127.0.0.1", 53)},
        .resources = &[_]config.types.ResourceConfig{.{
            .name = "empty-local",
            .type = .local,
            .format = .domain_list,
            .source = .{ .local = .{ .path = "" } },
        }},
        .global = null,
    };

    try std.testing.expectError(error.EmptyLocalPath, config.validator.validate(&cfg, allocator));
}

test "config.validator: remote resource url cannot be empty" {
    const allocator = std.testing.allocator;

    const cfg = config.types.Config{
        .listeners = &[_]config.types.Listener{minimalListener(53584)},
        .upstreams = &[_]config.types.Upstream{upstreamServer("u1", "127.0.0.1", 53)},
        .resources = &[_]config.types.ResourceConfig{.{
            .name = "empty-remote",
            .type = .remote,
            .format = .hosts,
            .source = .{ .remote = .{ .url = "" } },
        }},
        .global = null,
    };

    try std.testing.expectError(error.EmptyRemoteUrl, config.validator.validate(&cfg, allocator));
}
