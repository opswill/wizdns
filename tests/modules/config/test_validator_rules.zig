// Rule action ordering, phase, references, and value validation tests.

const std = @import("std");
const wizdns = @import("wizdns");

const config = wizdns.config;

fn minimalListener(port: u16) config.types.Listener {
    return .{ .name = "l1", .protocol = "udp", .address = "127.0.0.1", .port = port, .tls = null };
}

fn upstreamServer(name: []const u8, address: []const u8, port: u16) config.types.Upstream {
    return .{ .server = .{ .name = name, .address = address, .protocol = "udp", .port = port } };
}

test "config.validator: present rule phases cannot be empty" {
    const requests = [_]config.types.RequestRule{.{
        .match = .{ .@"and" = &.{} },
        .actions = &.{.{ .reject = .{ .rcode = "NXDOMAIN" } }},
    }};
    const responses = [_]config.types.ResponseRule{.{
        .match = .{ .@"and" = &.{} },
        .actions = &.{.{ .accept = {} }},
    }};
    for ([_]config.types.Rule{
        .{ .name = "empty-request", .request = &.{} },
        .{ .name = "unreachable-response", .request = &.{}, .response = &responses },
        .{ .name = "empty-response", .request = &requests, .response = &.{} },
    }) |rule| {
        const cfg = config.types.Config{
            .listeners = &.{minimalListener(53540)},
            .upstreams = &.{upstreamServer("u1", "127.0.0.1", 53)},
            .rules = &.{rule},
        };
        try std.testing.expectError(error.EmptyRulePhase, config.validator.validate(&cfg, std.testing.allocator));
    }
}

test "config.validator: continue must be last action" {
    const allocator = std.testing.allocator;

    const lst = minimalListener(53540);
    const up = upstreamServer("u1", "127.0.0.1", 53);

    const rules = [_]config.types.Rule{.{
        .name = "r1",
        .request = &[_]config.types.RequestRule{.{
            .match = .{ .qname = .{ .full = &[_][]const u8{"a.test"} } },
            .actions = &[_]config.types.Action{
                .{ .@"continue" = .{ .mark = "m1" } },
                .{ .reject = .{ .rcode = "3" } },
            },
        }},
    }};

    const cfg = config.types.Config{
        .listeners = &[_]config.types.Listener{lst},
        .upstreams = &[_]config.types.Upstream{up},
        .rules = rules[0..],
        .resources = &[_]config.types.ResourceConfig{},
        .global = null,
    };

    try std.testing.expectError(error.InvalidContinueActionOrder, config.validator.validate(&cfg, allocator));
}

test "config.validator: continue.mark must be globally unique" {
    const allocator = std.testing.allocator;

    const lst = minimalListener(53541);
    const up = upstreamServer("u1", "127.0.0.1", 53);

    const rules = [_]config.types.Rule{
        .{
            .name = "r1",
            .request = &[_]config.types.RequestRule{.{
                .match = .{ .qname = .{ .full = &[_][]const u8{"a.test"} } },
                .actions = &[_]config.types.Action{.{ .@"continue" = .{ .mark = "m1" } }},
            }},
        },
        .{
            .name = "r2",
            .request = &[_]config.types.RequestRule{.{
                .match = .{ .qname = .{ .full = &[_][]const u8{"b.test"} } },
                .actions = &[_]config.types.Action{.{ .@"continue" = .{ .mark = "m1" } }},
            }},
        },
    };

    const cfg = config.types.Config{
        .listeners = &[_]config.types.Listener{lst},
        .upstreams = &[_]config.types.Upstream{up},
        .rules = rules[0..],
        .resources = &[_]config.types.ResourceConfig{},
        .global = null,
    };

    try std.testing.expectError(error.DuplicateContinueMark, config.validator.validate(&cfg, allocator));
}

test "config.validator: upstream server address must be IP" {
    const allocator = std.testing.allocator;

    const lst = minimalListener(53542);
    const up = upstreamServer("u1", "dns.google", 53);

    const rule = config.types.Rule{ .name = "r1", .request = &[_]config.types.RequestRule{.{
        .match = .{ .qname = .{ .full = &[_][]const u8{"a.test"} } },
        .actions = &[_]config.types.Action{.{ .reject = .{ .rcode = "3" } }},
    }}, .response = null };

    const cfg = config.types.Config{
        .listeners = &[_]config.types.Listener{lst},
        .upstreams = &[_]config.types.Upstream{up},
        .rules = &[_]config.types.Rule{rule},
        .resources = &[_]config.types.ResourceConfig{},
        .global = null,
    };

    try std.testing.expectError(error.InvalidUpstreamAddress, config.validator.validate(&cfg, allocator));
}

test "config.validator: response continue must be last action" {
    const allocator = std.testing.allocator;

    const lst = minimalListener(53543);
    const up = upstreamServer("u1", "127.0.0.1", 53);

    const rules = [_]config.types.Rule{.{
        .name = "r1",
        .request = &[_]config.types.RequestRule{.{
            .match = .{ .qname = .{ .full = &[_][]const u8{"resp.test"} } },
            .actions = &[_]config.types.Action{.{ .reject = .{ .rcode = "3" } }},
        }},
        .response = &[_]config.types.ResponseRule{.{
            .match = .{ .rcode = &[_][]const u8{"0"} },
            .actions = &[_]config.types.Action{
                .{ .@"continue" = .{ .mark = "m1" } },
                .{ .accept = {} },
            },
        }},
    }};

    const cfg = config.types.Config{
        .listeners = &[_]config.types.Listener{lst},
        .upstreams = &[_]config.types.Upstream{up},
        .rules = rules[0..],
        .resources = &[_]config.types.ResourceConfig{},
        .global = null,
    };

    try std.testing.expectError(error.InvalidContinueActionOrder, config.validator.validate(&cfg, allocator));
}

test "config.validator: continue.mark must be globally unique across request and response" {
    const allocator = std.testing.allocator;

    const lst = minimalListener(53544);
    const up = upstreamServer("u1", "127.0.0.1", 53);

    const rules = [_]config.types.Rule{
        .{
            .name = "r1",
            .request = &[_]config.types.RequestRule{.{
                .match = .{ .qname = .{ .full = &[_][]const u8{"a.test"} } },
                .actions = &[_]config.types.Action{.{ .@"continue" = .{ .mark = "m1" } }},
            }},
        },
        .{
            .name = "r2",
            .request = &[_]config.types.RequestRule{.{
                .match = .{ .qname = .{ .full = &[_][]const u8{"b.test"} } },
                .actions = &[_]config.types.Action{.{ .reject = .{ .rcode = "3" } }},
            }},
            .response = &[_]config.types.ResponseRule{.{
                .match = .{ .rcode = &[_][]const u8{"0"} },
                .actions = &[_]config.types.Action{.{ .@"continue" = .{ .mark = "m1" } }},
            }},
        },
    };

    const cfg = config.types.Config{
        .listeners = &[_]config.types.Listener{lst},
        .upstreams = &[_]config.types.Upstream{up},
        .rules = rules[0..],
        .resources = &[_]config.types.ResourceConfig{},
        .global = null,
    };

    try std.testing.expectError(error.DuplicateContinueMark, config.validator.validate(&cfg, allocator));
}

test "config.validator: response-only rule is not allowed" {
    const allocator = std.testing.allocator;

    const lst = minimalListener(53549);
    const up = upstreamServer("u1", "127.0.0.1", 53);

    const rules = [_]config.types.Rule{.{
        .name = "r1",
        .request = null,
        .response = &[_]config.types.ResponseRule{.{
            .match = .{ .rcode = &[_][]const u8{"0"} },
            .actions = &[_]config.types.Action{.{ .accept = {} }},
        }},
    }};

    const cfg = config.types.Config{
        .listeners = &[_]config.types.Listener{lst},
        .upstreams = &[_]config.types.Upstream{up},
        .rules = rules[0..],
        .resources = &[_]config.types.ResourceConfig{},
        .global = null,
    };

    try std.testing.expectError(error.ResponseRequiresRequest, config.validator.validate(&cfg, allocator));
}

test "config.validator: accept action is invalid in request phase" {
    const allocator = std.testing.allocator;

    const lst = minimalListener(53545);
    const up = upstreamServer("u1", "127.0.0.1", 53);

    const rule = config.types.Rule{ .name = "r1", .request = &[_]config.types.RequestRule{.{
        .match = .{ .qname = .{ .full = &[_][]const u8{"a.test"} } },
        .actions = &[_]config.types.Action{.{ .accept = {} }},
    }}, .response = null };

    const cfg = config.types.Config{
        .listeners = &[_]config.types.Listener{lst},
        .upstreams = &[_]config.types.Upstream{up},
        .rules = &[_]config.types.Rule{rule},
        .resources = &[_]config.types.ResourceConfig{},
        .global = null,
    };

    try std.testing.expectError(error.InvalidActionForPhase, config.validator.validate(&cfg, allocator));
}

test "config.validator: rdata modify is invalid in request phase" {
    const allocator = std.testing.allocator;
    const lst = minimalListener(53550);
    const up = upstreamServer("u1", "127.0.0.1", 53);
    const rule = config.types.Rule{ .name = "r1", .request = &.{.{
        .match = .{ .qname = .{ .full = &.{"a.test"} } },
        .actions = &.{
            .{ .modify = .{ .set = .{ .rdata = .{ .addr = &.{"1.2.3.4"} } } } },
            .{ .forward = .{ .upstream = "u1" } },
        },
    }} };
    const cfg = config.types.Config{
        .listeners = &.{lst},
        .upstreams = &.{up},
        .rules = &.{rule},
        .resources = &.{},
        .global = null,
    };

    try std.testing.expectError(error.InvalidActionForPhase, config.validator.validate(&cfg, allocator));
}

test "config.validator: rdata modify rejects invalid and duplicate address families" {
    const allocator = std.testing.allocator;
    const lst = minimalListener(53551);
    const up = upstreamServer("u1", "127.0.0.1", 53);
    const cases = [_]struct { addrs: []const []const u8, expected: anyerror }{
        .{ .addrs = &.{"not-an-ip"}, .expected = error.InvalidIpAddress },
        .{ .addrs = &.{ "1.1.1.1", "2.2.2.2" }, .expected = error.DuplicateRdataAddressFamily },
    };

    for (cases) |case| {
        const rule = config.types.Rule{ .name = "r1", .request = &.{.{
            .match = .{ .qname = .{ .full = &.{"a.test"} } },
            .actions = &.{.{ .forward = .{ .upstream = "u1" } }},
        }}, .response = &.{.{
            .match = .{ .rcode = &.{"0"} },
            .actions = &.{
                .{ .modify = .{ .set = .{ .rdata = .{ .addr = case.addrs } } } },
                .{ .accept = {} },
            },
        }} };
        const cfg = config.types.Config{
            .listeners = &.{lst},
            .upstreams = &.{up},
            .rules = &.{rule},
            .resources = &.{},
            .global = null,
        };
        try std.testing.expectError(case.expected, config.validator.validate(&cfg, allocator));
    }
}

test "config.validator: forward action is invalid in response phase" {
    const allocator = std.testing.allocator;

    const lst = minimalListener(53546);
    const up = upstreamServer("u1", "127.0.0.1", 53);

    const rule = config.types.Rule{ .name = "r1", .request = &[_]config.types.RequestRule{.{
        .match = .{ .qname = .{ .full = &[_][]const u8{"resp-forward.test"} } },
        .actions = &[_]config.types.Action{.{ .reject = .{ .rcode = "3" } }},
    }}, .response = &[_]config.types.ResponseRule{.{
        .match = .{ .rcode = &[_][]const u8{"0"} },
        .actions = &[_]config.types.Action{.{ .forward = .{ .upstream = "u1" } }},
    }} };

    const cfg = config.types.Config{
        .listeners = &[_]config.types.Listener{lst},
        .upstreams = &[_]config.types.Upstream{up},
        .rules = &[_]config.types.Rule{rule},
        .resources = &[_]config.types.ResourceConfig{},
        .global = null,
    };

    try std.testing.expectError(error.InvalidActionForPhase, config.validator.validate(&cfg, allocator));
}

test "config.validator: last request action must be terminating or continue" {
    const allocator = std.testing.allocator;

    const lst = minimalListener(53547);
    const up = upstreamServer("u1", "127.0.0.1", 53);

    const rule = config.types.Rule{ .name = "r1", .request = &[_]config.types.RequestRule{.{
        .match = .{ .qname = .{ .full = &[_][]const u8{"a.test"} } },
        .actions = &[_]config.types.Action{.{ .modify = .{} }},
    }}, .response = null };

    const cfg = config.types.Config{
        .listeners = &[_]config.types.Listener{lst},
        .upstreams = &[_]config.types.Upstream{up},
        .rules = &[_]config.types.Rule{rule},
        .resources = &[_]config.types.ResourceConfig{},
        .global = null,
    };

    try std.testing.expectError(error.LastActionMustBeTerminating, config.validator.validate(&cfg, allocator));
}

test "config.validator: last response action must be terminating or continue" {
    const allocator = std.testing.allocator;

    const lst = minimalListener(53548);
    const up = upstreamServer("u1", "127.0.0.1", 53);

    const rule = config.types.Rule{ .name = "r1", .request = &[_]config.types.RequestRule{.{
        .match = .{ .qname = .{ .full = &[_][]const u8{"resp-last.test"} } },
        .actions = &[_]config.types.Action{.{ .reject = .{ .rcode = "3" } }},
    }}, .response = &[_]config.types.ResponseRule{.{
        .match = .{ .rcode = &[_][]const u8{"0"} },
        .actions = &[_]config.types.Action{.{ .modify = .{} }},
    }} };

    const cfg = config.types.Config{
        .listeners = &[_]config.types.Listener{lst},
        .upstreams = &[_]config.types.Upstream{up},
        .rules = &[_]config.types.Rule{rule},
        .resources = &[_]config.types.ResourceConfig{},
        .global = null,
    };

    try std.testing.expectError(error.LastActionMustBeTerminating, config.validator.validate(&cfg, allocator));
}

test "config.validator: listener match must reference an existing listener" {
    const allocator = std.testing.allocator;

    const lst = minimalListener(53550);
    const up = upstreamServer("u1", "127.0.0.1", 53);

    const rule = config.types.Rule{ .name = "r1", .request = &[_]config.types.RequestRule{.{
        .match = .{ .listener = &[_][]const u8{"missing-listener"} },
        .actions = &[_]config.types.Action{.{ .reject = .{ .rcode = "3" } }},
    }}, .response = null };

    const cfg = config.types.Config{
        .listeners = &[_]config.types.Listener{lst},
        .upstreams = &[_]config.types.Upstream{up},
        .rules = &[_]config.types.Rule{rule},
        .resources = &[_]config.types.ResourceConfig{},
        .global = null,
    };

    try std.testing.expectError(error.InvalidListenerReference, config.validator.validate(&cfg, allocator));
}

test "config.validator: DNS type match rejects invalid names and accepts TYPE notation" {
    const allocator = std.testing.allocator;
    const lst = minimalListener(53552);
    const up = upstreamServer("u1", "127.0.0.1", 53);

    const cases = [_]struct {
        match: config.types.RequestMatch,
        expected: ?anyerror,
    }{
        .{ .match = .{ .qtype = &.{} }, .expected = error.InvalidQueryType },
        .{ .match = .{ .qtype = &.{"not-a-type"} }, .expected = error.InvalidQueryType },
        .{ .match = .{ .qtype = &.{"TYPE65400"} }, .expected = null },
    };
    for (cases) |case| {
        const rule = config.types.Rule{ .name = "r1", .request = &.{.{
            .match = case.match,
            .actions = &.{.{ .reject = .{ .rcode = "3" } }},
        }} };
        const cfg = config.types.Config{
            .listeners = &.{lst},
            .upstreams = &.{up},
            .rules = &.{rule},
            .resources = &.{},
            .global = null,
        };
        if (case.expected) |expected| {
            try std.testing.expectError(expected, config.validator.validate(&cfg, allocator));
        } else {
            try config.validator.validate(&cfg, allocator);
        }
    }
}

test "config.validator: response RR match rejects invalid type names" {
    const allocator = std.testing.allocator;
    const lst = minimalListener(53553);
    const up = upstreamServer("u1", "127.0.0.1", 53);
    const rule = config.types.Rule{ .name = "r1", .request = &.{.{
        .match = .{ .qname = .{ .full = &.{"invalid-type.test"} } },
        .actions = &.{.{ .forward = .{ .upstream = "u1" } }},
    }}, .response = &.{.{
        .match = .{ .answer = .{ .type = &.{"not-a-type"} } },
        .actions = &.{.{ .accept = {} }},
    }} };
    const cfg = config.types.Config{
        .listeners = &.{lst},
        .upstreams = &.{up},
        .rules = &.{rule},
        .resources = &.{},
        .global = null,
    };

    try std.testing.expectError(error.InvalidQueryType, config.validator.validate(&cfg, allocator));
}

test "config.validator: RCODE matches and actions reject invalid values" {
    const allocator = std.testing.allocator;
    const lst = minimalListener(53554);
    const up = upstreamServer("u1", "127.0.0.1", 53);
    const cases = [_]struct {
        match: config.types.RequestMatch,
        action: config.types.Action,
    }{
        .{ .match = .{ .rcode = &.{"NOPE"} }, .action = .{ .reject = .{ .rcode = "3" } } },
        .{ .match = .{ .rcode = &.{"NODATA"} }, .action = .{ .reject = .{ .rcode = "3" } } },
        .{ .match = .{ .rcode = &.{"NOERROR"} }, .action = .{ .reject = .{ .rcode = "16" } } },
        .{ .match = .{ .rcode = &.{"NOERROR"} }, .action = .{ .reply = .{ .rcode = "NOPE" } } },
    };
    for (cases) |case| {
        const rule = config.types.Rule{ .name = "r1", .request = &.{.{
            .match = case.match,
            .actions = &.{case.action},
        }} };
        const cfg = config.types.Config{
            .listeners = &.{lst},
            .upstreams = &.{up},
            .rules = &.{rule},
            .resources = &.{},
            .global = null,
        };
        try std.testing.expectError(error.InvalidRcode, config.validator.validate(&cfg, allocator));
    }

    const valid_rule = config.types.Rule{ .name = "nodata-response", .request = &.{.{
        .match = .{ .qname = .{ .full = &.{"example.test"} } },
        .actions = &.{.{ .forward = .{ .upstream = "u1" } }},
    }}, .response = &.{.{
        .match = .{ .rcode = &.{"NODATA"} },
        .actions = &.{.{ .accept = {} }},
    }} };
    const valid_cfg = config.types.Config{
        .listeners = &.{lst},
        .upstreams = &.{up},
        .rules = &.{valid_rule},
        .resources = &.{},
        .global = null,
    };
    try config.validator.validate(&valid_cfg, allocator);
}

test "config.validator: terminating action must be last action" {
    const allocator = std.testing.allocator;

    const lst = minimalListener(53551);
    const up = upstreamServer("u1", "127.0.0.1", 53);

    const rule = config.types.Rule{ .name = "r1", .request = &[_]config.types.RequestRule{.{
        .match = .{ .qname = .{ .full = &[_][]const u8{"a.test"} } },
        .actions = &[_]config.types.Action{
            .{ .reject = .{ .rcode = "3" } },
            .{ .reject = .{ .rcode = "5" } },
        },
    }}, .response = null };

    const cfg = config.types.Config{
        .listeners = &[_]config.types.Listener{lst},
        .upstreams = &[_]config.types.Upstream{up},
        .rules = &[_]config.types.Rule{rule},
        .resources = &[_]config.types.ResourceConfig{},
        .global = null,
    };

    try std.testing.expectError(error.InvalidTerminatingActionOrder, config.validator.validate(&cfg, allocator));
}
