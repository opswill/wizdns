// Rule continuation, packet ownership and action metrics.

const std = @import("std");
const ti = @import("wizdns").internals;

const config_types = @import("wizdns").config.types;
const RuleEngine = @import("wizdns").rules.RuleEngine;
const rules_mod = ti.rules;
const dns = @import("wizdns").wire.dns;
const edns = dns.edns;
const metrics = @import("wizdns").observability.metrics;
const metrics_registry = @import("wizdns").observability.metrics_registry;
const resources_mod = @import("wizdns").resources;
const resource_types = @import("wizdns").resources.types;

const buildDnsQuery = @import("../../support/dns/dns_helpers.zig").buildDnsQuery;

fn buildAResponse(allocator: std.mem.Allocator, id: u16, qname: []const u8, ip: [4]u8, ttl: u32) ![]u8 {
    const q = try buildDnsQuery(allocator, id, qname, 1);
    defer allocator.free(q);

    const answer = [_]resource_types.ZoneRecord{
        .{ .name = qname, .rtype = .A, .ttl = ttl, .rdata = .{ .A = ip } },
    };

    return dns.buildReplyResponse(q, 0, .{}, answer[0..], &.{}, &.{}, allocator);
}

fn parseFirstAnswer(packet_bytes: []const u8, allocator: std.mem.Allocator) !dns.DnsResourceRecord {
    var pos: usize = 12;
    const qname = try dns.reconstructName(packet_bytes, &pos, allocator);
    defer allocator.free(qname);
    pos += 4;
    return dns.parseResourceRecord(packet_bytes, &pos, allocator);
}

fn appendOptRecord(packet_bytes: []const u8, allocator: std.mem.Allocator, rdata: []const u8) ![]u8 {
    var result = try allocator.alloc(u8, packet_bytes.len + 11 + rdata.len);
    @memcpy(result[0..packet_bytes.len], packet_bytes);
    std.mem.writeInt(u16, result[10..12], 1, .big);
    var pos = packet_bytes.len;
    result[pos] = 0;
    pos += 1;
    std.mem.writeInt(u16, result[pos..][0..2], 41, .big);
    std.mem.writeInt(u16, result[pos + 2 ..][0..2], 1232, .big);
    std.mem.writeInt(u32, result[pos + 4 ..][0..4], 0, .big);
    std.mem.writeInt(u16, result[pos + 8 ..][0..2], @intCast(rdata.len), .big);
    @memcpy(result[pos + 10 ..], rdata);
    return result;
}

fn expectLastEcs(allocator: std.mem.Allocator, modified: ?[]u8) !void {
    const bytes = modified orelse return error.MissingModifiedPacket;
    const opt = (try edns.parseEdnsFromPacket(bytes, allocator)) orelse return error.MissingEdns;
    defer opt.deinitView(allocator);
    const ecs = edns.findEdnsOption(&opt, .CLIENT_SUBNET) orelse return error.MissingEcs;
    const address = try edns.EcsOption.parse(ecs.data);
    try std.testing.expectEqualSlices(u8, &.{ 5, 6, 7 }, address.address);
}

fn evaluateResponseAndDeinit(
    allocator: std.mem.Allocator,
    engine: *const RuleEngine,
    response: []const u8,
    header: dns.DnsHeader,
) !void {
    const result = try engine.evaluateResponse(response, header, null, null, 0, allocator);
    defer result.deinit(allocator);
    try expectLastEcs(allocator, result.modified_packet);
    if (result.action != null) return error.TestUnexpectedResult;
}

fn evaluateRequestAndDeinit(allocator: std.mem.Allocator, engine: *RuleEngine, query: []const u8) !void {
    const context = rules_mod.request_match.RequestMatchContext{
        .result_allocator = allocator,
        .query_domain = "a.test",
        .query_domain_lower = "a.test",
        .query_type = 1,
        .request_packet = query,
    };
    const result = try engine.evaluateRequest(&context);
    defer result.deinit(allocator);
    try expectLastEcs(allocator, result.modified_packet);
}

test "rules.RuleEngine: continue(mark) accumulates mark and allows next rule to match" {
    const allocator = std.testing.allocator;

    const rules = [_]config_types.Rule{
        .{
            .name = "r1",
            .request = &[_]config_types.RequestRule{.{
                .match = .{ .qname = .{ .full = &[_][]const u8{"a.test"} } },
                .actions = &[_]config_types.Action{.{ .@"continue" = .{ .mark = "m1" } }},
            }},
        },
        .{
            .name = "r2",
            .request = &[_]config_types.RequestRule{.{
                .match = .{ .mark = "m1" },
                .actions = &[_]config_types.Action{.{ .reject = .{ .rcode = "3" } }},
            }},
        },
    };

    var engine = try RuleEngine.init(rules[0..], null, allocator);
    defer engine.deinit();

    var marks: rules_mod.request_match.MarkList = .empty;
    defer marks.deinit(allocator);

    var ctx = rules_mod.request_match.RequestMatchContext{
        .query_domain = "a.test",
        .query_domain_lower = "a.test",
        .marks = &marks,
    };

    const collector = try metrics.MetricsCollector.init(std.testing.io, allocator, &.{}, &rules, &.{});
    defer collector.deinit();
    metrics_registry.attachMetricsCollector(collector);
    defer metrics_registry.clearMetricsCollector(collector);

    ctx.result_allocator = std.testing.failing_allocator;
    try std.testing.expectError(error.OutOfMemory, engine.evaluateRequest(&ctx));
    ctx.result_allocator = allocator;
    const result = try engine.evaluateRequest(&ctx);
    var snapshot = try collector.snapshot(allocator);
    defer snapshot.deinit(allocator);
    try std.testing.expectEqual(3, snapshot.rules.matched_request);
    try std.testing.expectEqual(2, snapshot.rules.hits[0].hits);
    try std.testing.expectEqual(1, snapshot.rules.hits[1].hits);
    try std.testing.expectEqual(1, snapshot.actions.continue_count);
    switch (result.action) {
        .reject_rcode => |rcode| try std.testing.expectEqual(@as(u8, 3), rcode),
        else => return error.UnexpectedAction,
    }

    try std.testing.expectEqual(@as(usize, 1), marks.keys().len);
    try std.testing.expectEqualStrings("m1", marks.keys()[0]);
}

test "rules.RuleEngine: result allocator owns continue marks" {
    const rules = [_]config_types.Rule{.{
        .name = "marked",
        .request = &[_]config_types.RequestRule{.{
            .match = .{ .qname = .{ .full = &[_][]const u8{"a.test"} } },
            .actions = &[_]config_types.Action{.{ .@"continue" = .{ .mark = "m1" } }},
        }},
    }};

    var engine = try RuleEngine.init(&rules, null, std.heap.page_allocator);
    defer engine.deinit();

    var marks: rules_mod.request_match.MarkList = .empty;
    defer marks.deinit(std.testing.allocator);
    var ctx = rules_mod.request_match.RequestMatchContext{
        .query_domain = "a.test",
        .query_domain_lower = "a.test",
        .marks = &marks,
        .result_allocator = std.testing.allocator,
    };

    _ = try engine.evaluateRequest(&ctx);
    try std.testing.expectEqualStrings("m1", marks.keys()[0]);
}

test "rules.RuleEngine: start_index out of range uses default upstream" {
    const allocator = std.testing.allocator;

    const rules = [_]config_types.Rule{};

    var engine = try RuleEngine.init(rules[0..], null, allocator);
    defer engine.deinit();

    var ctx = rules_mod.request_match.RequestMatchContext{};

    const result = try engine.evaluateRequestFromIndex(&ctx, 999);
    switch (result.action) {
        .forward => |target| switch (target) {
            .default => {},
            else => return error.UnexpectedAction,
        },
        else => return error.UnexpectedAction,
    }
}

test "rules.RuleEngine: request index matches qname suffix candidates" {
    const allocator = std.testing.allocator;

    const rules = [_]config_types.Rule{
        .{
            .name = "suffix-hit",
            .request = &[_]config_types.RequestRule{.{
                .match = .{ .qname = .{ .suffix = &[_][]const u8{".example.test"} } },
                .actions = &[_]config_types.Action{.{ .reject = .{ .rcode = "3" } }},
            }},
        },
        .{
            .name = "unrelated",
            .request = &[_]config_types.RequestRule{.{
                .match = .{ .qname = .{ .full = &[_][]const u8{"other.test"} } },
                .actions = &[_]config_types.Action{.{ .reject = .{ .rcode = "2" } }},
            }},
        },
    };

    var engine = try RuleEngine.init(rules[0..], null, allocator);
    defer engine.deinit();

    var ctx = rules_mod.request_match.RequestMatchContext{
        .query_domain = "api.example.test",
        .query_domain_lower = "api.example.test",
    };

    const result = try engine.evaluateRequest(&ctx);
    switch (result.action) {
        .reject_rcode => |rcode| try std.testing.expectEqual(@as(u8, 3), rcode),
        else => return error.UnexpectedAction,
    }
}

test "rules.RuleEngine: request modify + continue discards modified packet" {
    const allocator = std.testing.allocator;

    const rules = [_]config_types.Rule{
        .{
            .name = "r1",
            .request = &[_]config_types.RequestRule{.{
                .match = .{ .qname = .{ .full = &[_][]const u8{"a.test"} } },
                .actions = &[_]config_types.Action{
                    .{ .modify = .{ .set = .{ .cache = false, .edns = .{ .ecs = "1.2.3.0/24" } } } },
                    .{ .@"continue" = .{} },
                },
            }},
        },
        .{
            .name = "r2",
            .request = &[_]config_types.RequestRule{.{
                .match = .{ .qname = .{ .full = &[_][]const u8{"a.test"} } },
                .actions = &[_]config_types.Action{.{ .reject = .{ .rcode = "3" } }},
            }},
        },
    };

    var engine = try RuleEngine.init(rules[0..], null, allocator);
    defer engine.deinit();

    const q = try buildDnsQuery(allocator, 0xABCD, "a.test", 1);
    defer allocator.free(q);

    var marks: rules_mod.request_match.MarkList = .empty;
    defer marks.deinit(allocator);

    var ctx = rules_mod.request_match.RequestMatchContext{
        .query_domain = "a.test",
        .query_domain_lower = "a.test",
        .query_type = 1,
        .request_packet = q,
        .marks = &marks,
    };

    const result = try engine.evaluateRequest(&ctx);
    try std.testing.expect(result.cache_allowed);
    switch (result.action) {
        .reject_rcode => |rcode| try std.testing.expectEqual(@as(u8, 3), rcode),
        else => return error.UnexpectedAction,
    }

    try std.testing.expect(result.modified_packet == null);
}

test "rules.RuleEngine: consecutive request modifies release partial EDNS state" {
    const allocator = std.testing.allocator;
    const actions = [_]config_types.Action{
        .{ .modify = .{ .set = .{ .edns = .{ .ecs = "1.2.3.0/24" } } } },
        .{ .modify = .{ .set = .{ .edns = .{ .ecs = "5.6.7.0/24" } } } },
        .{ .forward = .{ .upstream = "u1" } },
    };
    const request_rules = [_]config_types.RequestRule{.{
        .match = .{ .qname = .{ .full = &.{"a.test"} } },
        .actions = &actions,
    }};
    const rules = [_]config_types.Rule{.{ .name = "r1", .request = &request_rules }};
    var engine = try RuleEngine.init(&rules, null, allocator);
    defer engine.deinit();

    const query = try buildDnsQuery(allocator, 0xABCE, "a.test", 1);
    defer allocator.free(query);
    try std.testing.checkAllAllocationFailures(allocator, evaluateRequestAndDeinit, .{ &engine, query });
}

test "rules.RuleEngine: request reject(drop) returns reject_drop" {
    const allocator = std.testing.allocator;

    const rules = [_]config_types.Rule{.{
        .name = "r1",
        .request = &[_]config_types.RequestRule{.{
            .match = .{ .qname = .{ .full = &[_][]const u8{"a.test"} } },
            .actions = &[_]config_types.Action{.{ .reject = .{ .drop = true } }},
        }},
    }};

    var engine = try RuleEngine.init(rules[0..], null, allocator);
    defer engine.deinit();

    const q = try buildDnsQuery(allocator, 0xABCE, "a.test", 1);
    defer allocator.free(q);

    var ctx = rules_mod.request_match.RequestMatchContext{
        .query_domain = "a.test",
        .query_domain_lower = "a.test",
        .query_type = 1,
        .request_packet = q,
    };

    const result = try engine.evaluateRequest(&ctx);
    switch (result.action) {
        .reject_drop => {},
        else => return error.UnexpectedAction,
    }
    try std.testing.expect(result.modified_packet == null);
}

test "rules.RuleEngine: request modify edns ecs then forward keeps modified packet" {
    const allocator = std.testing.allocator;
    const rules = [_]config_types.Rule{.{
        .name = "r1",
        .request = &[_]config_types.RequestRule{.{
            .match = .{ .qname = .{ .full = &[_][]const u8{"a.test"} } },
            .actions = &[_]config_types.Action{
                .{ .modify = .{ .set = .{ .edns = .{ .ecs = "1.2.3.0/24" } } } },
                .{ .forward = .{ .upstream = "u1" } },
            },
        }},
    }};

    var engine = try RuleEngine.init(rules[0..], null, allocator);
    defer engine.deinit();

    const q = try buildDnsQuery(allocator, 0xABCF, "a.test", 1);
    defer allocator.free(q);

    var ctx = rules_mod.request_match.RequestMatchContext{
        .query_domain = "a.test",
        .query_domain_lower = "a.test",
        .query_type = 1,
        .request_packet = q,
        .request_id = "ecs-forward",
    };

    const result = try engine.evaluateRequest(&ctx);
    defer if (result.modified_packet) |pkt| allocator.free(pkt);

    switch (result.action) {
        .forward => |target| switch (target) {
            .named => |name| try std.testing.expectEqualStrings("u1", name),
            else => return error.UnexpectedAction,
        },
        else => return error.UnexpectedAction,
    }

    const modified = result.modified_packet orelse return error.TestUnexpectedResult;
    const parsed = (try edns.parseEdnsFromPacket(modified, allocator)) orelse return error.TestUnexpectedResult;
    defer parsed.deinitView(allocator);

    try std.testing.expect(edns.hasEdnsOption(&parsed, .CLIENT_SUBNET));
    const ecs_opt = edns.findEdnsOption(&parsed, .CLIENT_SUBNET) orelse return error.TestUnexpectedResult;
    const ecs_parsed = try edns.EcsOption.parse(ecs_opt.data);
    try std.testing.expectEqual(@as(u16, 1), ecs_parsed.family);
    try std.testing.expectEqual(@as(u8, 24), ecs_parsed.source_prefix_length);
    try std.testing.expectEqualSlices(u8, &[_]u8{ 1, 2, 3 }, ecs_parsed.address);
}

test "rules.RuleEngine: response evaluation only uses matched rule (accept wins)" {
    const allocator = std.testing.allocator;
    const rules = [_]config_types.Rule{
        .{
            .name = "r1",
            .request = &[_]config_types.RequestRule{.{
                .match = .{ .qname = .{ .full = &[_][]const u8{"other.test"} } },
                .actions = &[_]config_types.Action{.{ .forward = .{ .upstream = "u1" } }},
            }},
            .response = &[_]config_types.ResponseRule{.{
                .match = .{ .rcode = &[_][]const u8{"0"} },
                .actions = &[_]config_types.Action{.{ .reject = .{ .rcode = "2" } }},
            }},
        },
        .{
            .name = "r2",
            .request = &[_]config_types.RequestRule{.{
                .match = .{ .qname = .{ .full = &[_][]const u8{"a.test"} } },
                .actions = &[_]config_types.Action{.{ .forward = .{ .upstream = "u1" } }},
            }},
            .response = &[_]config_types.ResponseRule{.{
                .match = .{ .rcode = &[_][]const u8{"0"} },
                .actions = &[_]config_types.Action{.{ .accept = {} }},
            }},
        },
    };

    var engine = try RuleEngine.init(rules[0..], null, allocator);
    defer engine.deinit();

    const q = try buildDnsQuery(allocator, 0x1001, "a.test", 1);
    defer allocator.free(q);

    var ctx = rules_mod.request_match.RequestMatchContext{
        .query_domain = "a.test",
        .query_domain_lower = "a.test",
        .query_type = 1,
        .request_packet = q,
    };

    const req_res = try engine.evaluateRequest(&ctx);
    switch (req_res.action) {
        .forward => |target| switch (target) {
            .named => |name| try std.testing.expectEqualStrings("u1", name),
            else => return error.UnexpectedAction,
        },
        else => return error.UnexpectedAction,
    }
    try std.testing.expect(req_res.matched_rule_index != null);
    try std.testing.expectEqual(@as(?usize, 1), req_res.matched_rule_index);

    const resp = try dns.buildRejectResponse(q, 0, allocator);
    defer allocator.free(resp);
    const hdr = try dns.parseHeader(resp);

    const resp_res = try engine.evaluateResponse(resp, hdr, null, null, req_res.matched_rule_index, allocator);

    try std.testing.expect(resp_res.action == null);
    try std.testing.expect(resp_res.modified_packet == null);
    try std.testing.expect(resp_res.continue_from_index == null);
}

test "rules.RuleEngine: response modify + continue returns continue_from_index and discards modified packet" {
    const allocator = std.testing.allocator;
    const rules = [_]config_types.Rule{
        .{
            .name = "r1",
            .request = &[_]config_types.RequestRule{.{
                .match = .{ .qname = .{ .full = &[_][]const u8{"a.test"} } },
                .actions = &[_]config_types.Action{.{ .forward = .{ .upstream = "u1" } }},
            }},
            .response = &[_]config_types.ResponseRule{.{
                .match = .{ .rcode = &[_][]const u8{"0"} },
                .actions = &[_]config_types.Action{
                    .{ .modify = .{ .set = .{ .cache = false, .edns = .{ .ecs = "1.2.3.0/24" } } } },
                    .{ .@"continue" = .{ .mark = "rm" } },
                },
            }},
        },
        .{
            .name = "r2",
            .request = null,
            .response = null,
        },
    };

    var engine = try RuleEngine.init(rules[0..], null, allocator);
    defer engine.deinit();

    const q = try buildDnsQuery(allocator, 0x2002, "a.test", 1);
    defer allocator.free(q);

    var ctx = rules_mod.request_match.RequestMatchContext{
        .query_domain = "a.test",
        .query_domain_lower = "a.test",
        .query_type = 1,
        .request_packet = q,
    };

    const req_res = try engine.evaluateRequest(&ctx);
    try std.testing.expectEqual(@as(usize, 0), req_res.matched_rule_index.?);

    const resp = try dns.buildRejectResponse(q, 0, allocator);
    defer allocator.free(resp);
    const hdr = try dns.parseHeader(resp);

    const resp_res = try engine.evaluateResponse(resp, hdr, null, null, req_res.matched_rule_index, allocator);
    try std.testing.expect(resp_res.cache_allowed);

    try std.testing.expect(resp_res.action == null);
    try std.testing.expect(resp_res.modified_packet == null);
    try std.testing.expectEqual(@as(usize, 1), resp_res.continue_from_index.?);
    try std.testing.expectEqualStrings("rm", resp_res.continue_mark.?);
}

test "rules.RuleEngine: continue without mark does not add marks" {
    const allocator = std.testing.allocator;

    const rules = [_]config_types.Rule{
        .{
            .name = "r1",
            .request = &[_]config_types.RequestRule{.{
                .match = .{ .qname = .{ .full = &[_][]const u8{"a.test"} } },
                .actions = &[_]config_types.Action{.{ .@"continue" = .{} }},
            }},
        },
        .{
            .name = "r2",
            .request = &[_]config_types.RequestRule{.{
                .match = .{ .mark = "m1" },
                .actions = &[_]config_types.Action{.{ .reject = .{ .rcode = "3" } }},
            }},
        },
    };

    var engine = try RuleEngine.init(rules[0..], null, allocator);
    defer engine.deinit();

    var marks: rules_mod.request_match.MarkList = .empty;
    defer marks.deinit(allocator);

    var ctx = rules_mod.request_match.RequestMatchContext{
        .query_domain = "a.test",
        .query_domain_lower = "a.test",
        .marks = &marks,
    };

    const result = try engine.evaluateRequest(&ctx);
    switch (result.action) {
        .forward => |target| switch (target) {
            .default => {},
            else => return error.UnexpectedAction,
        },
        else => return error.UnexpectedAction,
    }

    try std.testing.expectEqual(@as(usize, 0), marks.keys().len);
}

test "rules.RuleEngine: continue(mark) dedupes marks across multiple rules" {
    const allocator = std.testing.allocator;

    const rules = [_]config_types.Rule{
        .{
            .name = "r1",
            .request = &[_]config_types.RequestRule{.{
                .match = .{ .qname = .{ .full = &[_][]const u8{"a.test"} } },
                .actions = &[_]config_types.Action{.{ .@"continue" = .{ .mark = "m1" } }},
            }},
        },
        .{
            .name = "r2",
            .request = &[_]config_types.RequestRule{.{
                .match = .{ .qname = .{ .full = &[_][]const u8{"a.test"} } },
                .actions = &[_]config_types.Action{.{ .@"continue" = .{ .mark = "m1" } }},
            }},
        },
        .{
            .name = "r3",
            .request = &[_]config_types.RequestRule{.{
                .match = .{ .mark = "m1" },
                .actions = &[_]config_types.Action{.{ .reject = .{ .rcode = "3" } }},
            }},
        },
    };

    var engine = try RuleEngine.init(rules[0..], null, allocator);
    defer engine.deinit();

    var marks: rules_mod.request_match.MarkList = .empty;
    defer marks.deinit(allocator);

    var ctx = rules_mod.request_match.RequestMatchContext{
        .query_domain = "a.test",
        .query_domain_lower = "a.test",
        .marks = &marks,
    };

    const result = try engine.evaluateRequest(&ctx);
    switch (result.action) {
        .reject_rcode => |rcode| try std.testing.expectEqual(@as(u8, 3), rcode),
        else => return error.UnexpectedAction,
    }

    try std.testing.expectEqual(@as(usize, 1), marks.keys().len);
    try std.testing.expectEqualStrings("m1", marks.keys()[0]);
}

test "rules.RuleEngine: response binds by matched rule index" {
    const allocator = std.testing.allocator;
    const rules = [_]config_types.Rule{
        .{
            .name = "r1",
            .request = null,
            .response = &[_]config_types.ResponseRule{.{
                .match = .{ .rcode = &[_][]const u8{"0"} },
                .actions = &[_]config_types.Action{.{ .reject = .{ .rcode = "2" } }},
            }},
        },
    };

    var engine = try RuleEngine.init(rules[0..], null, allocator);
    defer engine.deinit();

    const q = try buildDnsQuery(allocator, 0x3003, "a.test", 1);
    defer allocator.free(q);

    const resp = try dns.buildRejectResponse(q, 0, allocator);
    defer allocator.free(resp);
    const hdr = try dns.parseHeader(resp);

    const resp_res = try engine.evaluateResponse(resp, hdr, null, null, 0, allocator);
    try std.testing.expect(resp_res.action != null);
    switch (resp_res.action.?) {
        .reject_rcode => |rcode| try std.testing.expectEqual(@as(u8, 2), rcode),
        else => return error.UnexpectedAction,
    }
    try std.testing.expect(resp_res.modified_packet == null);
    try std.testing.expect(resp_res.continue_from_index == null);
}

test "rules.RuleEngine: response with invalid matched rule index accepts" {
    const allocator = std.testing.allocator;

    const rules = [_]config_types.Rule{.{ .name = "r1", .request = null, .response = null }};
    var engine = try RuleEngine.init(rules[0..], null, allocator);
    defer engine.deinit();

    const q = try buildDnsQuery(allocator, 0x3004, "a.test", 1);
    defer allocator.free(q);

    const resp = try dns.buildRejectResponse(q, 0, allocator);
    defer allocator.free(resp);
    const hdr = try dns.parseHeader(resp);

    const resp_res = try engine.evaluateResponse(resp, hdr, null, null, 1, allocator);

    try std.testing.expect(resp_res.action == null);
    try std.testing.expect(resp_res.modified_packet == null);
    try std.testing.expect(resp_res.continue_from_index == null);
}

test "rules.RuleEngine: malformed response EDNS fails instead of matching as absent" {
    const allocator = std.testing.allocator;
    const response_rules = [_]config_types.ResponseRule{.{
        .match = .{ .rcode = &[_][]const u8{"0"} },
        .actions = &[_]config_types.Action{.{ .accept = {} }},
    }};
    const rules = [_]config_types.Rule{.{ .name = "r1", .request = null, .response = &response_rules }};
    var engine = try RuleEngine.init(rules[0..], null, allocator);
    defer engine.deinit();

    const query = try buildDnsQuery(allocator, 0x3005, "a.test", 1);
    defer allocator.free(query);
    const response = try dns.buildRejectResponse(query, 0, allocator);
    defer allocator.free(response);
    const malformed = try appendOptRecord(response, allocator, &[_]u8{ 0, 8, 0, 4, 1 });
    defer allocator.free(malformed);

    try std.testing.expectError(
        error.PacketTooShort,
        engine.evaluateResponse(malformed, try dns.parseHeader(malformed), null, null, 0, allocator),
    );
}

test "rules.RuleEngine: response EDNS predicates allocate nothing and ECS edit propagates allocation failure" {
    const allocator = std.testing.allocator;
    const query = try buildDnsQuery(allocator, 0x3006, "a.test", 1);
    defer allocator.free(query);
    const response = try dns.buildRejectResponse(query, 0, allocator);
    defer allocator.free(response);
    const with_edns = try appendOptRecord(response, allocator, &[_]u8{ 0, 12, 0, 1, 0 });
    defer allocator.free(with_edns);

    const header = try dns.parseHeader(with_edns);
    var failing = std.testing.FailingAllocator.init(allocator, .{ .fail_index = 0 });
    const reject = &[_]config_types.Action{.{ .reject = .{ .drop = true } }};
    var summary = try RuleEngine.init(&.{.{ .name = "header", .response = &.{.{
        .match = .{ .rcode = &.{"0"} },
        .actions = reject,
    }} }}, null, allocator);
    defer summary.deinit();
    const result = try summary.evaluateResponse(with_edns, header, null, null, 0, failing.allocator());
    defer result.deinit(failing.allocator());
    try std.testing.expect(result.action.? == .reject_drop);
    try std.testing.expect(!failing.has_induced_failure);

    var options = try RuleEngine.init(&.{.{ .name = "options", .response = &.{.{
        .match = .{ .@"and" = &.{.{ .exists = .{ .edns = .{ .fields = .{ .padding = true } } } }} },
        .actions = reject,
    }} }}, null, allocator);
    defer options.deinit();
    const inspected = try dns.response_validation.inspect(with_edns, null);
    for ([_]?dns.response_validation.Layout{ null, inspected.layout }) |layout| {
        const matched = try options.evaluateResponseWithLayout(with_edns, header, null, null, 0, failing.allocator(), layout);
        defer matched.deinit(failing.allocator());
        try std.testing.expect(matched.action.? == .reject_drop);
        try std.testing.expect(!failing.has_induced_failure);
    }
    var editor = try RuleEngine.init(&.{.{ .name = "edit", .response = &.{.{
        .match = .{ .rcode = &.{"0"} },
        .actions = &.{ .{ .modify = .{ .set = .{ .edns = .{ .ecs = "192.0.2.0/24" } } } }, .{ .accept = {} } },
    }} }}, null, allocator);
    defer editor.deinit();
    try std.testing.expectError(error.OutOfMemory, editor.evaluateResponse(with_edns, header, null, null, 0, failing.allocator()));
    const changed = try editor.evaluateResponseWithLayout(with_edns, header, null, null, 0, allocator, inspected.layout);
    defer changed.deinit(allocator);
    const opt = (try dns.edns.parser.parseView(changed.modified_packet.?, null)).?;
    try std.testing.expect(dns.edns.hasEdnsOption(&opt, .PADDING) and dns.edns.hasEdnsOption(&opt, .CLIENT_SUBNET));
}

test "rules.RuleEngine: response modify + accept keeps modified_packet" {
    const allocator = std.testing.allocator;

    const rules = [_]config_types.Rule{
        .{
            .name = "r1",
            .request = null,
            .response = &[_]config_types.ResponseRule{.{
                .match = .{ .rcode = &[_][]const u8{"0"} },
                .actions = &[_]config_types.Action{
                    .{ .modify = .{ .set = .{ .edns = .{ .ecs = "1.2.3.0/24" } } } },
                    .{ .accept = {} },
                },
            }},
        },
    };

    var engine = try RuleEngine.init(rules[0..], null, allocator);
    defer engine.deinit();

    const q = try buildDnsQuery(allocator, 0x3005, "a.test", 1);
    defer allocator.free(q);

    const resp = try dns.buildRejectResponse(q, 0, allocator);
    defer allocator.free(resp);
    const hdr = try dns.parseHeader(resp);

    const resp_res = try engine.evaluateResponse(resp, hdr, null, null, 0, allocator);
    defer if (resp_res.modified_packet) |pkt| allocator.free(pkt);

    try std.testing.expect(resp_res.action == null);
    try std.testing.expect(resp_res.modified_packet != null);
    try std.testing.expect(resp_res.continue_from_index == null);

    const hdr2 = try dns.parseHeader(resp_res.modified_packet.?);
    try std.testing.expectEqual(@as(u16, hdr.arcount + 1), hdr2.arcount);
}

test "rules.RuleEngine: consecutive response modifies release partial EDNS state" {
    const allocator = std.testing.allocator;
    const actions = [_]config_types.Action{
        .{ .modify = .{ .set = .{ .edns = .{ .ecs = "1.2.3.0/24" } } } },
        .{ .modify = .{ .set = .{ .edns = .{ .ecs = "5.6.7.0/24" } } } },
        .{ .accept = {} },
    };
    const response_rules = [_]config_types.ResponseRule{.{ .match = .{ .rcode = &.{"0"} }, .actions = &actions }};
    const rules = [_]config_types.Rule{.{ .name = "r1", .response = &response_rules }};
    var engine = try RuleEngine.init(&rules, null, allocator);
    defer engine.deinit();

    const query = try buildDnsQuery(allocator, 0x3016, "a.test", 1);
    defer allocator.free(query);
    const response = try dns.buildRejectResponse(query, 0, allocator);
    defer allocator.free(response);

    try std.testing.checkAllAllocationFailures(
        allocator,
        evaluateResponseAndDeinit,
        .{ &engine, response, try dns.parseHeader(response) },
    );
}

test "rules.RuleEngine: response result allocator owns modified packet" {
    const allocator = std.testing.allocator;
    const engine_allocator = std.heap.page_allocator;

    const rules = [_]config_types.Rule{
        .{
            .name = "r1",
            .request = null,
            .response = &[_]config_types.ResponseRule{.{
                .match = .{ .rcode = &[_][]const u8{"0"} },
                .actions = &[_]config_types.Action{
                    .{ .modify = .{ .set = .{ .edns = .{ .ecs = "1.2.3.0/24" } } } },
                    .{ .accept = {} },
                },
            }},
        },
    };

    var engine = try RuleEngine.init(rules[0..], null, engine_allocator);
    defer engine.deinit();

    const q = try buildDnsQuery(allocator, 0x3015, "a.test", 1);
    defer allocator.free(q);

    const resp = try dns.buildRejectResponse(q, 0, allocator);
    defer allocator.free(resp);
    const hdr = try dns.parseHeader(resp);

    const resp_res = try engine.evaluateResponse(resp, hdr, null, null, 0, allocator);
    defer if (resp_res.modified_packet) |pkt| allocator.free(pkt);

    try std.testing.expect(resp_res.action == null);
    try std.testing.expect(resp_res.modified_packet != null);
}

test "rules.RuleEngine: response modify + reject discards modified_packet" {
    const allocator = std.testing.allocator;

    const rules = [_]config_types.Rule{
        .{
            .name = "r1",
            .request = null,
            .response = &[_]config_types.ResponseRule{.{
                .match = .{ .rcode = &[_][]const u8{"0"} },
                .actions = &[_]config_types.Action{
                    .{ .modify = .{ .set = .{ .edns = .{ .ecs = "1.2.3.0/24" } } } },
                    .{ .reject = .{ .rcode = "3" } },
                },
            }},
        },
    };

    const collector = try metrics.MetricsCollector.init(std.testing.io, allocator, &.{}, &rules, &.{});
    defer collector.deinit();
    metrics_registry.attachMetricsCollector(collector);
    defer metrics_registry.clearMetricsCollector(collector);

    var engine = try RuleEngine.init(rules[0..], null, allocator);
    defer engine.deinit();

    const q = try buildDnsQuery(allocator, 0x3006, "a.test", 1);
    defer allocator.free(q);

    const resp = try dns.buildRejectResponse(q, 0, allocator);
    defer allocator.free(resp);
    const hdr = try dns.parseHeader(resp);

    const resp_res = try engine.evaluateResponse(resp, hdr, null, null, 0, allocator);
    try std.testing.expect(resp_res.action != null);
    switch (resp_res.action.?) {
        .reject_rcode => |rcode| try std.testing.expectEqual(@as(u8, 3), rcode),
        else => return error.UnexpectedAction,
    }
    try std.testing.expect(resp_res.modified_packet == null);
    try std.testing.expect(resp_res.continue_from_index == null);

    var snapshot = try collector.snapshot(allocator);
    defer snapshot.deinit(allocator);
    try std.testing.expectEqual(@as(u64, 1), snapshot.actions.reject);
    try std.testing.expectEqual(@as(u64, 1), snapshot.actions.reject_by_rcode[@backingInt(metrics.RcodeBucket.NXDOMAIN)]);
}

test "rules.RuleEngine: response reject(drop) returns reject_drop" {
    const allocator = std.testing.allocator;

    const rules = [_]config_types.Rule{.{
        .name = "r1",
        .request = null,
        .response = &[_]config_types.ResponseRule{.{
            .match = .{ .rcode = &[_][]const u8{"0"} },
            .actions = &[_]config_types.Action{.{ .reject = .{ .drop = true } }},
        }},
    }};

    var engine = try RuleEngine.init(rules[0..], null, allocator);
    defer engine.deinit();

    const q = try buildDnsQuery(allocator, 0x3007, "a.test", 1);
    defer allocator.free(q);

    const resp = try dns.buildRejectResponse(q, 0, allocator);
    defer allocator.free(resp);
    const hdr = try dns.parseHeader(resp);

    const resp_res = try engine.evaluateResponse(resp, hdr, null, null, 0, allocator);
    try std.testing.expect(resp_res.action != null);
    switch (resp_res.action.?) {
        .reject_drop => {},
        else => return error.UnexpectedAction,
    }
    try std.testing.expect(resp_res.modified_packet == null);
    try std.testing.expect(resp_res.continue_from_index == null);
}

test "rules.RuleEngine: response modify rdata addr and ttl updates answer" {
    const allocator = std.testing.allocator;

    const rules = [_]config_types.Rule{.{
        .name = "r1",
        .request = null,
        .response = &[_]config_types.ResponseRule{.{
            .match = .{ .rcode = &[_][]const u8{"0"} },
            .actions = &[_]config_types.Action{
                .{ .modify = .{ .set = .{ .rdata = .{ .addr = &[_][]const u8{"5.6.7.8"} }, .ttl = 120 } } },
                .{ .accept = {} },
            },
        }},
    }};

    var engine = try RuleEngine.init(rules[0..], null, allocator);
    defer engine.deinit();

    const resp = try buildAResponse(allocator, 0x3008, "a.test", .{ 1, 2, 3, 4 }, 60);
    defer allocator.free(resp);
    const hdr = try dns.parseHeader(resp);

    const resp_res = try engine.evaluateResponse(resp, hdr, null, null, 0, allocator);
    defer if (resp_res.modified_packet) |pkt| allocator.free(pkt);

    try std.testing.expect(resp_res.action == null);
    const modified = resp_res.modified_packet orelse return error.TestUnexpectedResult;
    const rr = try parseFirstAnswer(modified, allocator);
    defer allocator.free(rr.name);

    try std.testing.expectEqual(@as(u32, 120), rr.ttl);
    const ip = (try dns.extractIpFromRdata(rr.rtype, rr.rdata, allocator)) orelse return error.TestUnexpectedResult;
    defer allocator.free(ip);
    try std.testing.expectEqualStrings("5.6.7.8", ip);
}

test "rules.RuleEngine: response reply(resource=hosts) returns reply_response" {
    const allocator = std.testing.allocator;

    var res_mgr = try resources_mod.ResourceManager.init(std.testing.io, allocator, null);
    defer res_mgr.deinit();

    try res_mgr.addResource(.{
        .name = "hosts1",
        .type = .@"inline",
        .format = .hosts,
        .source = .{
            .@"inline" = .{
                .data = &[_][]const u8{
                    "1.2.3.4 a.test",
                },
            },
        },
    });

    const rules = [_]config_types.Rule{
        .{
            .name = "r1",
            .request = null,
            .response = &[_]config_types.ResponseRule{.{
                .match = .{ .rcode = &[_][]const u8{"0"} },
                .actions = &[_]config_types.Action{ .{ .modify = .{ .set = .{ .cache = false } } }, .{ .reply = .{ .rcode = "0", .resource = "hosts1" } } },
            }},
        },
    };

    var engine = try RuleEngine.init(rules[0..], &res_mgr, allocator);
    defer engine.deinit();

    const q = try buildDnsQuery(allocator, 0x4001, "a.test", 1);
    defer allocator.free(q);

    const resp = try dns.buildRejectResponse(q, 0, allocator);
    defer allocator.free(resp);
    const hdr = try dns.parseHeader(resp);

    const resp_res = try engine.evaluateResponse(resp, hdr, null, null, 0, allocator);
    try std.testing.expect(!resp_res.cache_allowed);
    try std.testing.expect(resp_res.modified_packet == null);
    try std.testing.expect(resp_res.continue_from_index == null);
    try std.testing.expect(resp_res.action != null);

    switch (resp_res.action.?) {
        .reply_response => |pkt| {
            defer allocator.free(pkt);
            const hdr2 = try dns.parseHeader(pkt);
            try std.testing.expect(hdr2.ancount > 0);
        },
        else => return error.UnexpectedAction,
    }

    const no_data_query = try buildDnsQuery(allocator, 0x4002, "a.test", 28);
    defer allocator.free(no_data_query);
    const no_data_upstream = try dns.buildRejectResponse(no_data_query, 0, allocator);
    defer allocator.free(no_data_upstream);
    const no_data_result = try engine.evaluateResponse(no_data_upstream, try dns.parseHeader(no_data_upstream), null, null, 0, allocator);
    switch (no_data_result.action orelse return error.UnexpectedAction) {
        .reply_response => |pkt| {
            defer allocator.free(pkt);
            const response_header = try dns.parseHeader(pkt);
            try std.testing.expectEqual(@as(u8, 0), response_header.rcode);
            try std.testing.expectEqual(@as(u16, 0), response_header.ancount);
        },
        else => return error.UnexpectedAction,
    }
}

test "rules.RuleEngine: response reply(resource=hosts) returns NXDOMAIN when name is absent" {
    const allocator = std.testing.allocator;

    var res_mgr = try resources_mod.ResourceManager.init(std.testing.io, allocator, null);
    defer res_mgr.deinit();

    try res_mgr.addResource(.{
        .name = "hosts1",
        .type = .@"inline",
        .format = .hosts,
        .source = .{ .@"inline" = .{ .data = &[_][]const u8{
            "1.2.3.4 a.test",
        } } },
    });

    const rules = [_]config_types.Rule{
        .{
            .name = "r1",
            .request = null,
            .response = &[_]config_types.ResponseRule{.{
                .match = .{ .rcode = &[_][]const u8{"0"} },
                .actions = &[_]config_types.Action{.{ .reply = .{ .rcode = "0", .resource = "hosts1" } }},
            }},
        },
    };

    var engine = try RuleEngine.init(rules[0..], &res_mgr, allocator);
    defer engine.deinit();

    const q = try buildDnsQuery(allocator, 0x4002, "missing.test", 1);
    defer allocator.free(q);

    const resp = try dns.buildRejectResponse(q, 0, allocator);
    defer allocator.free(resp);
    const hdr = try dns.parseHeader(resp);

    const resp_res = try engine.evaluateResponse(resp, hdr, null, null, 0, allocator);
    try std.testing.expect(resp_res.modified_packet == null);
    try std.testing.expect(resp_res.continue_from_index == null);
    try std.testing.expect(resp_res.action != null);

    switch (resp_res.action.?) {
        .reject_rcode => |rcode| try std.testing.expectEqual(@as(u8, 3), rcode),
        else => return error.UnexpectedAction,
    }
}

test "rules.RuleEngine: response reply(resource=zone_file) returns reply_response" {
    const allocator = std.testing.allocator;

    var res_mgr = try resources_mod.ResourceManager.init(std.testing.io, allocator, null);
    defer res_mgr.deinit();

    try res_mgr.addResource(.{
        .name = "zone1",
        .type = .@"inline",
        .format = .zone_file,
        .source = .{
            .@"inline" = .{
                .data = &[_][]const u8{
                    "a.test 60 IN A 1.2.3.4",
                    "a.test 60 IN CAA 0 issue letsencrypt.org",
                },
            },
        },
    });

    const rules = [_]config_types.Rule{
        .{
            .name = "r1",
            .request = null,
            .response = &[_]config_types.ResponseRule{.{
                .match = .{ .rcode = &[_][]const u8{"0"} },
                .actions = &[_]config_types.Action{.{ .reply = .{ .rcode = "0", .resource = "zone1" } }},
            }},
        },
    };

    var engine = try RuleEngine.init(rules[0..], &res_mgr, allocator);
    defer engine.deinit();

    const q = try buildDnsQuery(allocator, 0x4003, "a.test", 1);
    defer allocator.free(q);

    const resp = try dns.buildRejectResponse(q, 0, allocator);
    defer allocator.free(resp);
    const hdr = try dns.parseHeader(resp);

    const resp_res = try engine.evaluateResponse(resp, hdr, null, null, 0, allocator);
    try std.testing.expect(resp_res.modified_packet == null);
    try std.testing.expect(resp_res.continue_from_index == null);
    try std.testing.expect(resp_res.action != null);

    switch (resp_res.action.?) {
        .reply_response => |pkt| {
            defer allocator.free(pkt);
            const hdr2 = try dns.parseHeader(pkt);
            try std.testing.expectEqual(@as(u8, 0), hdr2.rcode);
            try std.testing.expect(hdr2.ancount > 0);
        },
        else => return error.UnexpectedAction,
    }

    const no_data_query = try buildDnsQuery(allocator, 0x4004, "a.test", 28);
    defer allocator.free(no_data_query);
    const no_data_upstream = try dns.buildRejectResponse(no_data_query, 0, allocator);
    defer allocator.free(no_data_upstream);
    const no_data_result = try engine.evaluateResponse(no_data_upstream, try dns.parseHeader(no_data_upstream), null, null, 0, allocator);
    switch (no_data_result.action orelse return error.UnexpectedAction) {
        .reply_response => |pkt| {
            defer allocator.free(pkt);
            const response_header = try dns.parseHeader(pkt);
            try std.testing.expectEqual(@as(u8, 0), response_header.rcode);
            try std.testing.expectEqual(@as(u16, 0), response_header.ancount);
        },
        else => return error.UnexpectedAction,
    }

    const any_query = try buildDnsQuery(allocator, 0x4005, "a.test", 255);
    defer allocator.free(any_query);
    const any_upstream = try dns.buildRejectResponse(any_query, 0, allocator);
    defer allocator.free(any_upstream);
    const any_result = try engine.evaluateResponse(any_upstream, try dns.parseHeader(any_upstream), null, null, 0, allocator);
    switch (any_result.action orelse return error.UnexpectedAction) {
        .reply_response => |pkt| {
            defer allocator.free(pkt);
            const response_header = try dns.parseHeader(pkt);
            try std.testing.expectEqual(@as(u16, 1), response_header.ancount);
            const rr = try parseFirstAnswer(pkt, allocator);
            defer allocator.free(rr.name);
            try std.testing.expectEqual(@as(u16, 1), rr.rtype);
        },
        else => return error.UnexpectedAction,
    }
}

test "rules.RuleEngine: response reply(resource=domain_list) rejects unsupported format" {
    const allocator = std.testing.allocator;

    var res_mgr = try resources_mod.ResourceManager.init(std.testing.io, allocator, null);
    defer res_mgr.deinit();

    try res_mgr.addResource(.{
        .name = "domains1",
        .type = .@"inline",
        .format = .domain_list,
        .source = .{ .@"inline" = .{ .data = &[_][]const u8{"a.test"} } },
    });

    const rules = [_]config_types.Rule{
        .{
            .name = "r1",
            .request = null,
            .response = &[_]config_types.ResponseRule{.{
                .match = .{ .rcode = &[_][]const u8{"0"} },
                .actions = &[_]config_types.Action{.{ .reply = .{ .rcode = "0", .resource = "domains1" } }},
            }},
        },
    };

    var engine = try RuleEngine.init(rules[0..], &res_mgr, allocator);
    defer engine.deinit();

    const q = try buildDnsQuery(allocator, 0x4004, "a.test", 1);
    defer allocator.free(q);

    const resp = try dns.buildRejectResponse(q, 0, allocator);
    defer allocator.free(resp);
    const hdr = try dns.parseHeader(resp);

    try std.testing.expectError(error.UnsupportedResourceFormat, engine.evaluateResponse(resp, hdr, null, null, 0, allocator));
}

test "rules.RuleEngine: response reply(resource=zone_file) returns NXDOMAIN when name is absent" {
    const allocator = std.testing.allocator;

    var res_mgr = try resources_mod.ResourceManager.init(std.testing.io, allocator, null);
    defer res_mgr.deinit();

    try res_mgr.addResource(.{
        .name = "zone1",
        .type = .@"inline",
        .format = .zone_file,
        .source = .{ .@"inline" = .{ .data = &[_][]const u8{
            "a.test 60 IN A 1.2.3.4",
        } } },
    });

    const rules = [_]config_types.Rule{
        .{
            .name = "r1",
            .request = null,
            .response = &[_]config_types.ResponseRule{.{
                .match = .{ .rcode = &[_][]const u8{"0"} },
                .actions = &[_]config_types.Action{.{ .reply = .{ .rcode = "0", .resource = "zone1" } }},
            }},
        },
    };

    var engine = try RuleEngine.init(rules[0..], &res_mgr, allocator);
    defer engine.deinit();

    const q = try buildDnsQuery(allocator, 0x4004, "missing.test", 1);
    defer allocator.free(q);

    const resp = try dns.buildRejectResponse(q, 0, allocator);
    defer allocator.free(resp);
    const hdr = try dns.parseHeader(resp);

    const resp_res = try engine.evaluateResponse(resp, hdr, null, null, 0, allocator);
    try std.testing.expect(resp_res.modified_packet == null);
    try std.testing.expect(resp_res.continue_from_index == null);
    try std.testing.expect(resp_res.action != null);

    switch (resp_res.action.?) {
        .reject_rcode => |rcode| try std.testing.expectEqual(@as(u8, 3), rcode),
        else => return error.UnexpectedAction,
    }
}

test "rules.RuleEngine: response reply(resource=zone_file) keeps CNAME chain for A query" {
    const allocator = std.testing.allocator;

    var res_mgr = try resources_mod.ResourceManager.init(std.testing.io, allocator, null);
    defer res_mgr.deinit();

    try res_mgr.addResource(.{
        .name = "zone1",
        .type = .@"inline",
        .format = .zone_file,
        .source = .{
            .@"inline" = .{
                .data = &[_][]const u8{
                    "alias.test 60 IN CNAME target.test",
                    "target.test 60 IN A 5.6.7.8",
                    "target.test 60 IN TXT \"hello\"",
                },
            },
        },
    });

    const rules = [_]config_types.Rule{
        .{
            .name = "r1",
            .request = null,
            .response = &[_]config_types.ResponseRule{.{
                .match = .{ .rcode = &[_][]const u8{"0"} },
                .actions = &[_]config_types.Action{.{ .reply = .{ .rcode = "0", .resource = "zone1" } }},
            }},
        },
    };

    var engine = try RuleEngine.init(rules[0..], &res_mgr, allocator);
    defer engine.deinit();

    const q = try buildDnsQuery(allocator, 0x4005, "alias.test", 1);
    defer allocator.free(q);

    const resp = try dns.buildRejectResponse(q, 0, allocator);
    defer allocator.free(resp);
    const hdr = try dns.parseHeader(resp);

    const resp_res = try engine.evaluateResponse(resp, hdr, null, null, 0, allocator);
    try std.testing.expect(resp_res.action != null);

    switch (resp_res.action.?) {
        .reply_response => |pkt| {
            defer allocator.free(pkt);
            const hdr2 = try dns.parseHeader(pkt);
            try std.testing.expectEqual(@as(u8, 0), hdr2.rcode);
            try std.testing.expect(hdr2.ancount >= 2);

            var pos: usize = 12;
            for (0..hdr2.qdcount) |_| {
                const qname = try dns.reconstructName(pkt, &pos, allocator);
                allocator.free(qname);
                pos += 4;
            }

            var has_cname = false;
            var has_a = false;
            for (0..hdr2.ancount) |_| {
                const rr = try dns.parseResourceRecord(pkt, &pos, allocator);
                defer allocator.free(rr.name);
                if (rr.rtype == 5) {
                    try std.testing.expectEqualStrings("alias.test", rr.name);
                    has_cname = true;
                }
                if (rr.rtype == 1 and rr.rdata.len == 4) {
                    try std.testing.expectEqualStrings("target.test", rr.name);
                    has_a = true;
                }
            }

            try std.testing.expect(has_cname);
            try std.testing.expect(has_a);
        },
        else => return error.UnexpectedAction,
    }
}

test "rules.RuleEngine: response reply(explicit sections) filters by qtype and keeps CNAME" {
    const allocator = std.testing.allocator;

    const answer_raw = [_]resource_types.ZoneRecord{
        .{ .name = "a.test", .rtype = .A, .ttl = 60, .rdata = .{ .A = .{ 1, 2, 3, 4 } } },
        .{ .name = "a.test", .rtype = .AAAA, .ttl = 60, .rdata = .{ .AAAA = @splat(0) } },
        .{ .name = "a.test", .rtype = .TXT, .ttl = 60, .rdata = .{ .TXT = "hello" } },
        .{ .name = "a.test", .rtype = .CNAME, .ttl = 60, .rdata = .{ .CNAME = "target.test" } },
    };
    const authority_raw = [_]resource_types.ZoneRecord{
        .{ .name = "a.test", .rtype = .NS, .ttl = 60, .rdata = .{ .NS = "ns1.test" } },
    };
    const additional_raw = [_]resource_types.ZoneRecord{
        .{ .name = "a.test", .rtype = .TXT, .ttl = 60, .rdata = .{ .TXT = "ignored" } },
    };

    const rules = [_]config_types.Rule{
        .{
            .name = "r1",
            .request = null,
            .response = &[_]config_types.ResponseRule{.{
                .match = .{ .rcode = &[_][]const u8{"0"} },
                .actions = &[_]config_types.Action{.{ .reply = .{
                    .rcode = "0",
                    .answer = answer_raw[0..],
                    .authority = authority_raw[0..],
                    .additional = additional_raw[0..],
                } }},
            }},
        },
    };

    var engine = try RuleEngine.init(rules[0..], null, allocator);
    defer engine.deinit();

    const q = try buildDnsQuery(allocator, 0x4006, "a.test", 1);
    defer allocator.free(q);

    const resp = try dns.buildRejectResponse(q, 0, allocator);
    defer allocator.free(resp);
    const hdr = try dns.parseHeader(resp);

    const resp_res = try engine.evaluateResponse(resp, hdr, null, null, 0, allocator);
    try std.testing.expect(resp_res.action != null);

    switch (resp_res.action.?) {
        .reply_response => |pkt| {
            defer allocator.free(pkt);
            const hdr2 = try dns.parseHeader(pkt);

            try std.testing.expectEqual(@as(u16, 2), hdr2.ancount);
            try std.testing.expectEqual(@as(u16, 0), hdr2.nscount);
            try std.testing.expectEqual(@as(u16, 0), hdr2.arcount);

            var pos: usize = 12;
            for (0..hdr2.qdcount) |_| {
                const qname = try dns.reconstructName(pkt, &pos, allocator);
                allocator.free(qname);
                pos += 4;
            }

            var has_cname = false;
            var has_a = false;
            for (0..hdr2.ancount) |_| {
                const rr = try dns.parseResourceRecord(pkt, &pos, allocator);
                defer allocator.free(rr.name);
                if (rr.rtype == 5) has_cname = true;
                if (rr.rtype == 1) has_a = true;
            }

            try std.testing.expect(has_cname);
            try std.testing.expect(has_a);
        },
        else => return error.UnexpectedAction,
    }
}

test "rules.RuleEngine: response reply(explicit sections) qtype=AAAA keeps AAAA and CNAME" {
    const allocator = std.testing.allocator;

    const answer_raw = [_]resource_types.ZoneRecord{
        .{ .name = "a.test", .rtype = .A, .ttl = 60, .rdata = .{ .A = .{ 1, 2, 3, 4 } } },
        .{ .name = "a.test", .rtype = .AAAA, .ttl = 60, .rdata = .{ .AAAA = @splat(0) } },
        .{ .name = "a.test", .rtype = .CNAME, .ttl = 60, .rdata = .{ .CNAME = "target.test" } },
    };

    const rules = [_]config_types.Rule{
        .{
            .name = "r1",
            .request = null,
            .response = &[_]config_types.ResponseRule{.{
                .match = .{ .rcode = &[_][]const u8{"0"} },
                .actions = &[_]config_types.Action{.{ .reply = .{
                    .rcode = "0",
                    .answer = answer_raw[0..],
                } }},
            }},
        },
    };

    var engine = try RuleEngine.init(rules[0..], null, allocator);
    defer engine.deinit();

    const q = try buildDnsQuery(allocator, 0x4007, "a.test", 28);
    defer allocator.free(q);

    const resp = try dns.buildRejectResponse(q, 0, allocator);
    defer allocator.free(resp);
    const hdr = try dns.parseHeader(resp);

    const resp_res = try engine.evaluateResponse(resp, hdr, null, null, 0, allocator);
    try std.testing.expect(resp_res.action != null);

    switch (resp_res.action.?) {
        .reply_response => |pkt| {
            defer allocator.free(pkt);
            const hdr2 = try dns.parseHeader(pkt);
            try std.testing.expectEqual(@as(u16, 2), hdr2.ancount);

            var pos: usize = 12;
            for (0..hdr2.qdcount) |_| {
                const qname = try dns.reconstructName(pkt, &pos, allocator);
                allocator.free(qname);
                pos += 4;
            }

            var has_cname = false;
            var has_aaaa = false;
            for (0..hdr2.ancount) |_| {
                const rr = try dns.parseResourceRecord(pkt, &pos, allocator);
                defer allocator.free(rr.name);
                if (rr.rtype == 5) has_cname = true;
                if (rr.rtype == 28) has_aaaa = true;
            }

            try std.testing.expect(has_cname);
            try std.testing.expect(has_aaaa);
        },
        else => return error.UnexpectedAction,
    }
}

test "rules.RuleEngine: response reply(explicit sections) defaults missing name to qname and allows override" {
    const allocator = std.testing.allocator;

    const answer_raw = [_]resource_types.ZoneRecord{
        .{ .name = "", .rtype = .A, .ttl = 60, .rdata = .{ .A = .{ 1, 2, 3, 4 } } },
        .{ .name = "override.test", .rtype = .A, .ttl = 60, .rdata = .{ .A = .{ 5, 6, 7, 8 } } },
    };

    const rules = [_]config_types.Rule{
        .{
            .name = "r1",
            .request = null,
            .response = &[_]config_types.ResponseRule{.{
                .match = .{ .rcode = &[_][]const u8{"0"} },
                .actions = &[_]config_types.Action{.{ .reply = .{
                    .rcode = "0",
                    .answer = answer_raw[0..],
                } }},
            }},
        },
    };

    var engine = try RuleEngine.init(rules[0..], null, allocator);
    defer engine.deinit();

    const q = try buildDnsQuery(allocator, 0x4008, "a.test", 1);
    defer allocator.free(q);

    const resp = try dns.buildRejectResponse(q, 0, allocator);
    defer allocator.free(resp);
    const hdr = try dns.parseHeader(resp);

    const resp_res = try engine.evaluateResponse(resp, hdr, null, null, 0, allocator);
    try std.testing.expect(resp_res.action != null);

    switch (resp_res.action.?) {
        .reply_response => |pkt| {
            defer allocator.free(pkt);
            const hdr2 = try dns.parseHeader(pkt);
            try std.testing.expectEqual(@as(u16, 2), hdr2.ancount);

            var pos: usize = 12;
            for (0..hdr2.qdcount) |_| {
                const qname = try dns.reconstructName(pkt, &pos, allocator);
                allocator.free(qname);
                pos += 4;
            }

            const rr1 = try dns.parseResourceRecord(pkt, &pos, allocator);
            defer allocator.free(rr1.name);
            const rr2 = try dns.parseResourceRecord(pkt, &pos, allocator);
            defer allocator.free(rr2.name);

            try std.testing.expect(std.mem.eql(u8, rr1.name, "a.test"));
            try std.testing.expect(std.mem.eql(u8, rr2.name, "override.test"));
        },
        else => return error.UnexpectedAction,
    }
}

test "rules.RuleEngine: response reply(explicit sections) qtype=ANY keeps all records" {
    const allocator = std.testing.allocator;

    const answer_raw = [_]resource_types.ZoneRecord{
        .{ .name = "a.test", .rtype = .A, .ttl = 60, .rdata = .{ .A = .{ 1, 2, 3, 4 } } },
        .{ .name = "a.test", .rtype = .AAAA, .ttl = 60, .rdata = .{ .AAAA = @splat(0) } },
        .{ .name = "a.test", .rtype = .TXT, .ttl = 60, .rdata = .{ .TXT = "hello" } },
        .{ .name = "a.test", .rtype = .CNAME, .ttl = 60, .rdata = .{ .CNAME = "target.test" } },
    };

    const rules = [_]config_types.Rule{
        .{
            .name = "r1",
            .request = null,
            .response = &[_]config_types.ResponseRule{.{
                .match = .{ .rcode = &[_][]const u8{"0"} },
                .actions = &[_]config_types.Action{.{ .reply = .{
                    .rcode = "0",
                    .answer = answer_raw[0..],
                } }},
            }},
        },
    };

    var engine = try RuleEngine.init(rules[0..], null, allocator);
    defer engine.deinit();

    const q = try buildDnsQuery(allocator, 0x4008, "a.test", 255);
    defer allocator.free(q);

    const resp = try dns.buildRejectResponse(q, 0, allocator);
    defer allocator.free(resp);
    const hdr = try dns.parseHeader(resp);

    const resp_res = try engine.evaluateResponse(resp, hdr, null, null, 0, allocator);
    try std.testing.expect(resp_res.action != null);

    switch (resp_res.action.?) {
        .reply_response => |pkt| {
            defer allocator.free(pkt);
            const hdr2 = try dns.parseHeader(pkt);
            try std.testing.expectEqual(@as(u16, 4), hdr2.ancount);
        },
        else => return error.UnexpectedAction,
    }
}

test "rules.RuleEngine: response reply flags default keeps RD only" {
    const allocator = std.testing.allocator;

    const answer_raw = [_]resource_types.ZoneRecord{
        .{ .name = "a.test", .rtype = .A, .ttl = 60, .rdata = .{ .A = .{ 1, 1, 1, 1 } } },
    };

    const rules = [_]config_types.Rule{
        .{
            .name = "r1",
            .request = null,
            .response = &[_]config_types.ResponseRule{.{
                .match = .{ .rcode = &[_][]const u8{"0"} },
                .actions = &[_]config_types.Action{.{ .reply = .{ .rcode = "0", .answer = answer_raw[0..] } }},
            }},
        },
    };

    var engine = try RuleEngine.init(rules[0..], null, allocator);
    defer engine.deinit();

    // 1) RD=1
    const q1 = try buildDnsQuery(allocator, 0x4010, "a.test", 1);
    defer allocator.free(q1);

    const resp1 = try dns.buildRejectResponse(q1, 0, allocator);
    defer allocator.free(resp1);
    const hdr1 = try dns.parseHeader(resp1);

    const res1 = try engine.evaluateResponse(resp1, hdr1, null, null, 0, allocator);
    try std.testing.expect(res1.action != null);
    switch (res1.action.?) {
        .reply_response => |pkt| {
            defer allocator.free(pkt);
            const h = try dns.parseHeader(pkt);
            try std.testing.expectEqual(@as(u8, 1), h.rd);
            try std.testing.expectEqual(@as(u8, 0), h.aa);
            try std.testing.expectEqual(@as(u8, 0), h.ra);
            try std.testing.expectEqual(@as(u8, 0), h.ad);
            try std.testing.expectEqual(@as(u8, 0), h.cd);
        },
        else => return error.UnexpectedAction,
    }

    const q2 = try buildDnsQuery(allocator, 0x4011, "a.test", 1);
    defer allocator.free(q2);
    std.mem.writeInt(u16, q2[2..4], 0x0000, .big);

    const resp2 = try dns.buildRejectResponse(q2, 0, allocator);
    defer allocator.free(resp2);
    const hdr2 = try dns.parseHeader(resp2);

    const res2 = try engine.evaluateResponse(resp2, hdr2, null, null, 0, allocator);
    try std.testing.expect(res2.action != null);
    switch (res2.action.?) {
        .reply_response => |pkt| {
            defer allocator.free(pkt);
            const h = try dns.parseHeader(pkt);
            try std.testing.expectEqual(@as(u8, 0), h.rd);
        },
        else => return error.UnexpectedAction,
    }
}

test "rules.RuleEngine: response reply flags allow aa/ra/ad/cd" {
    const allocator = std.testing.allocator;

    const answer_raw = [_]resource_types.ZoneRecord{
        .{ .name = "a.test", .rtype = .A, .ttl = 60, .rdata = .{ .A = .{ 1, 1, 1, 1 } } },
    };

    const rules = [_]config_types.Rule{
        .{
            .name = "r1",
            .request = null,
            .response = &[_]config_types.ResponseRule{.{
                .match = .{ .rcode = &[_][]const u8{"0"} },
                .actions = &[_]config_types.Action{.{ .reply = .{
                    .rcode = "0",
                    .answer = answer_raw[0..],
                    .flags = .{ .aa = true, .ra = true, .ad = true, .cd = true },
                } }},
            }},
        },
    };

    var engine = try RuleEngine.init(rules[0..], null, allocator);
    defer engine.deinit();

    const q = try buildDnsQuery(allocator, 0x4012, "a.test", 1);
    defer allocator.free(q);

    const resp = try dns.buildRejectResponse(q, 0, allocator);
    defer allocator.free(resp);
    const hdr = try dns.parseHeader(resp);

    const res = try engine.evaluateResponse(resp, hdr, null, null, 0, allocator);
    try std.testing.expect(res.action != null);
    switch (res.action.?) {
        .reply_response => |pkt| {
            defer allocator.free(pkt);
            const h = try dns.parseHeader(pkt);
            try std.testing.expectEqual(@as(u8, 1), h.rd);
            try std.testing.expectEqual(@as(u8, 1), h.aa);
            try std.testing.expectEqual(@as(u8, 1), h.ra);
            try std.testing.expectEqual(@as(u8, 1), h.ad);
            try std.testing.expectEqual(@as(u8, 1), h.cd);
        },
        else => return error.UnexpectedAction,
    }
}

fn checkMarkChain(allocator: std.mem.Allocator) !void {
    var marks: rules_mod.request_match.MarkList = .empty;
    defer marks.deinit(allocator);
    var names: [128][2]u8 = undefined;
    for (&names, 0..) |*name, i| {
        name.* = .{ 'm', @intCast(i) };
        try marks.put(allocator, name, {});
    }
    for (&names, 0..) |*name, i| {
        try std.testing.expect(marks.contains(name));
        try std.testing.expectEqualStrings(name, marks.keys()[i]);
    }
    try marks.put(allocator, "mA", {});
    try std.testing.expectEqual(names.len, marks.count());
}

test "rules: growing mark chains retain first insertion order and roll back allocation failures" {
    try std.testing.checkAllAllocationFailures(std.testing.allocator, checkMarkChain, .{});
}

test "rules: request source and response RDATA share IPv4 and IPv6 resource matching" {
    const a = std.testing.allocator;
    var manager = try resources_mod.ResourceManager.init(std.testing.io, a, null);
    defer manager.deinit();
    try manager.addResource(.{ .name = "nets", .type = .@"inline", .format = .addr_list, .source = .{ .@"inline" = .{ .data = &.{ "192.0.2.0/24", "2001:db8::/32" } } } });
    manager.freeze();
    const addr = config_types.AddrMatcher{ .resource = &.{"nets"} };
    const drop = &[_]config_types.Action{.{ .reject = .{ .drop = true } }};
    var engine = try RuleEngine.init(&.{.{
        .name = "nets",
        .request = &.{.{ .match = .{ .source_addr = addr }, .actions = drop }},
        .response = &.{.{ .match = .{ .answer = .{ .rdata = .{ .addr = addr } } }, .actions = drop }},
    }}, &manager, a);
    defer engine.deinit();
    const resolve = @import("wizdns").platform.compat.dns_resolve;
    for ([_][]const u8{ "192.0.2.1", "2001:db8::1", "198.51.100.1", "2001:db9::1" }, 0..) |name, i| {
        const source = try resolve.parseIpLiteral(name, 5300);
        const request = try engine.evaluateRequest(&.{ .source_addr = source, .resource_manager = &manager });
        defer request.deinit(a);
        try std.testing.expectEqual(i < 2, request.action == .reject_drop);
        const answer: resource_types.ZoneRecord = switch (try source.getIpBytes()) {
            .ip4 => |ip| .{ .name = "ip.test", .rtype = .A, .ttl = 60, .rdata = .{ .A = ip } },
            .ip6 => |ip| .{ .name = "ip.test", .rtype = .AAAA, .ttl = 60, .rdata = .{ .AAAA = ip } },
        };
        const query = try buildDnsQuery(a, 42, "ip.test", @backingInt(answer.rtype));
        defer a.free(query);
        const packet = try dns.buildReplyResponse(query, 0, .{}, &.{answer}, &.{}, &.{}, a);
        defer a.free(packet);
        const response = try engine.evaluateResponse(packet, try dns.parseHeader(packet), query, null, 0, a);
        defer response.deinit(a);
        try std.testing.expectEqual(i < 2, response.action != null and response.action.? == .reject_drop);
    }
}

test "rules.RuleEngine: cache-only edits use the last setting without allocating packets" {
    const a = std.testing.allocator;
    const disable = config_types.Action{ .modify = .{ .set = .{ .cache = false } } };
    const enable = config_types.Action{ .modify = .{ .set = .{ .cache = true } } };
    const rule = config_types.Rule{
        .name = "policy",
        .request = &.{.{ .match = .{ .qtype = &.{"A"} }, .actions = &.{ disable, enable, .{ .forward = .{ .upstream = "u1" } } } }},
        .response = &.{.{ .match = .{ .rcode = &.{"NOERROR"} }, .actions = &.{ enable, disable, .accept } }},
    };
    var engine = try RuleEngine.init(&.{rule}, null, a);
    defer engine.deinit();
    const request = try engine.evaluateRequest(&.{ .query_type = 1, .result_allocator = std.testing.failing_allocator });
    try std.testing.expect(request.cache_allowed and request.modified_packet == null);
    try std.testing.expectEqualStrings("u1", request.action.forward.named);
    const packet = try buildAResponse(a, 1, "policy.test", .{ 1, 2, 3, 4 }, 60);
    defer a.free(packet);
    const result = try engine.evaluateResponse(packet, try dns.parseHeader(packet), null, null, 0, std.testing.failing_allocator);
    try std.testing.expect(!result.cache_allowed and result.modified_packet == null);
}
