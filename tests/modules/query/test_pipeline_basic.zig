// Query pipeline basic tests.

const std = @import("std");
const wizdns = @import("wizdns");

const config_types = wizdns.config.types;
const rules_mod = wizdns.rules;
const upstreams = wizdns.upstream;
const query_mod = wizdns.query;
const dns = wizdns.wire.dns;
const resource_types = wizdns.resources.types;
const dns_resolve = wizdns.platform.compat.dns_resolve;
const async_driver_mod = wizdns.internals.outbound.dns_client.async_driver;
const ResponseBody = wizdns.runtime.response_body.ResponseBody;

const buildDnsQuery = @import("../../support/dns/dns_helpers.zig").buildDnsQuery;

fn encodeDomain(buf: []u8, start: usize, domain: []const u8) usize {
    var p = start;
    var rest = domain;
    if (rest.len > 0 and rest[rest.len - 1] == '.') {
        rest = rest[0 .. rest.len - 1];
    }

    var it = std.mem.splitScalar(u8, rest, '.');
    while (it.next()) |label| {
        if (label.len == 0) continue;
        buf[p] = @intCast(label.len);
        p += 1;
        @memcpy(buf[p .. p + label.len], label);
        p += label.len;
    }
    buf[p] = 0;
    return p + 1;
}

fn calcQuestionLen(query: []const u8) !usize {
    const hdr = try dns.parseHeader(query);
    try std.testing.expectEqual(@as(u16, 1), hdr.qdcount);

    var pos: usize = 12;
    while (pos < query.len) {
        const len = query[pos];
        if (len == 0) {
            pos += 1;
            break;
        }
        pos += 1 + len;
    }
    if (pos + 4 > query.len) return error.Truncated;
    pos += 4;
    return pos - 12;
}

const AnswerSpec = struct {
    owner: []const u8,
    ttl: u32,
    addr: [4]u8,
};

fn buildAResponse(allocator: std.mem.Allocator, query: []const u8, answer: AnswerSpec) ![]u8 {
    const qlen = try calcQuestionLen(query);
    const name_len = answer.owner.len + 2;
    const resp_len = 12 + qlen + name_len + 10 + 4;
    var resp = try allocator.alloc(u8, resp_len);
    errdefer allocator.free(resp);

    const id = std.mem.readInt(u16, query[0..2], .big);
    std.mem.writeInt(u16, resp[0..2], id, .big);
    std.mem.writeInt(u16, resp[2..4], 0x8180, .big);
    std.mem.writeInt(u16, resp[4..6], 1, .big);
    std.mem.writeInt(u16, resp[6..8], 1, .big);
    std.mem.writeInt(u16, resp[8..10], 0, .big);
    std.mem.writeInt(u16, resp[10..12], 0, .big);
    @memcpy(resp[12 .. 12 + qlen], query[12 .. 12 + qlen]);

    var pos: usize = 12 + qlen;
    pos = encodeDomain(resp, pos, answer.owner);
    std.mem.writeInt(u16, resp[pos..][0..2], 1, .big);
    std.mem.writeInt(u16, resp[pos + 2 ..][0..2], 1, .big);
    std.mem.writeInt(u32, resp[pos + 4 ..][0..4], answer.ttl, .big);
    std.mem.writeInt(u16, resp[pos + 8 ..][0..2], 4, .big);
    pos += 10;
    @memcpy(resp[pos .. pos + 4], answer.addr[0..]);
    return resp;
}

fn ignoreQueryCompletion(_: *anyopaque, _: u64, completion: upstreams.async_operation.UpstreamCompletion) void {
    var owned = completion;
    owned.deinit();
}

fn requestIdArray(request_id: []const u8) [8]u8 {
    var out = @as([8]u8, @splat(0));
    @memcpy(out[0..@min(out.len, request_id.len)], request_id[0..@min(out.len, request_id.len)]);
    return out;
}

fn ownedResponse(body: []u8, allocator: std.mem.Allocator) upstreams.OwnedQueryResponse {
    return .{ .body = @import("wizdns").runtime.response_body.ResponseBody.allocatorOwned(allocator, body), .effective_rcode = 0 };
}

fn checkCanceled(cancel_flag: ?*wizdns.runtime.async_query_types.CancelFlag) !void {
    const flag = cancel_flag orelse return;
    if (flag.load(.acquire)) return error.Canceled;
}

fn queryBlockingAllocWithIdCancelable(
    dispatcher: *query_mod.Dispatcher,
    query_packet: []const u8,
    allocator: std.mem.Allocator,
    request_id: []const u8,
    listener_name: ?[]const u8,
    source_addr: ?dns_resolve.Address,
    cancel_flag: ?*wizdns.runtime.async_query_types.CancelFlag,
) !?upstreams.OwnedQueryResponse {
    var op = query_mod.operation.Operation.init();
    defer op.deinit();

    var step = try op.startForwardOnly(.{
        .dispatcher = dispatcher,
        .target = dispatcher.upstream,
        .query_packet = query_packet,
        .request_id = requestIdArray(request_id),
        .listener_name = listener_name,
        .source_addr = source_addr,
        .allocator = allocator,
        .completion_ctx = dispatcher,
        .completion_fn = ignoreQueryCompletion,
    });

    while (true) {
        checkCanceled(cancel_flag) catch |err| {
            step.deinit();
            return err;
        };
        switch (step) {
            .final_response => |*resp| {
                const body = allocator.dupe(u8, resp.body.slice()) catch |err| {
                    step.deinit();
                    return err;
                };
                step.deinit();
                return ownedResponse(body, allocator);
            },
            .drop => {
                step.deinit();
                return null;
            },
            .failed => |err| {
                step.deinit();
                return err;
            },
            .pending_upstream => |pending| {
                const upstream_blocking = @import("../../support/dns/upstream_blocking.zig");
                var upstream_resp = upstream_blocking.queryBlocking(
                    pending.target,
                    pending.request.name,
                    pending.request.qtype,
                    pending.request.query_packet,
                    request_id,
                    cancel_flag,
                ) catch |err| {
                    step.deinit();
                    return err;
                };
                const generation = pending.request.generation;
                step.deinit();
                const body = query_mod.operation.ResponseBody.moveFrom(&upstream_resp.body);
                step = op.resumeUpstream(generation, .{ .ok = .{ .body = body, .effective_rcode = upstream_resp.effective_rcode } });
            },
        }
    }
}

const FakeAsyncDriver = struct {
    mode: Mode,
    rcode: u8 = 0,
    raw_body: []const u8 = &.{},
    submit_count: usize = 0,
    pending_token: ?async_driver_mod.QueryToken = null,
    pending_query: []const u8 = &.{},

    const Mode = enum {
        reject,
        raw,
    };

    fn submit(ptr: *anyopaque, req: async_driver_mod.QueryRequest, allocator: std.mem.Allocator) anyerror!void {
        _ = allocator;
        const self: *FakeAsyncDriver = @ptrCast(@alignCast(ptr));
        self.submit_count += 1;
        self.pending_token = req.token;
        self.pending_query = req.dns_query;
    }

    fn cancel(ptr: *anyopaque, token: async_driver_mod.QueryToken) void {
        const self: *FakeAsyncDriver = @ptrCast(@alignCast(ptr));
        if (self.pending_token == token) {
            self.pending_token = null;
            self.pending_query = &.{};
        }
    }

    fn nextDeadlineNs(ptr: *anyopaque) ?u64 {
        _ = ptr;
        return null;
    }

    fn pollFd(ptr: *anyopaque) ?async_driver_mod.DriverFd {
        _ = ptr;
        return null;
    }

    fn emit(self: *FakeAsyncDriver, allocator: std.mem.Allocator) ![]u8 {
        return switch (self.mode) {
            .reject => dns.buildRejectResponse(self.pending_query, self.rcode, allocator),
            .raw => allocator.dupe(u8, self.raw_body),
        };
    }

    fn onEvent(
        ptr: *anyopaque,
        now_ns: u64,
        _: async_driver_mod.DriverReady,
        allocator: std.mem.Allocator,
        out: *std.ArrayList(async_driver_mod.QueryResponse),
    ) anyerror!void {
        _ = now_ns;
        const self: *FakeAsyncDriver = @ptrCast(@alignCast(ptr));
        const token = self.pending_token orelse return;
        self.pending_token = null;
        const body = try self.emit(allocator);
        try out.append(allocator, .{
            .token = token,
            .body = @import("wizdns").runtime.response_body.ResponseBody.allocatorOwned(allocator, body),
        });
        return;
    }

    fn onTimeout(
        ptr: *anyopaque,
        now_ns: u64,
        allocator: std.mem.Allocator,
        out: *std.ArrayList(async_driver_mod.QueryResponse),
    ) anyerror!void {
        return onEvent(ptr, now_ns, .{}, allocator, out);
    }

    fn metrics(ptr: *anyopaque) async_driver_mod.DriverMetricsSnapshot {
        _ = ptr;
        return .{};
    }

    fn deinit(ptr: *anyopaque) void {
        _ = ptr;
    }

    const vtable = async_driver_mod.AsyncDriver.VTable{
        .submit = submit,
        .cancel = cancel,
        .next_deadline_ns = nextDeadlineNs,
        .poll_fd = pollFd,
        .on_event = onEvent,
        .on_timeout = onTimeout,
        .metrics = metrics,
        .deinit = deinit,
    };

    fn asDriver(self: *FakeAsyncDriver) async_driver_mod.AsyncDriver {
        return .{ .ptr = self, .vtable = &vtable };
    }
};

fn makeServer(name: []const u8, allocator: std.mem.Allocator, drivers: []async_driver_mod.AsyncDriver) upstreams.Server {
    return .{
        .name = name,
        .allocator = allocator,
        .resolver = .{
            .workers = 1,
            .name = name,
            .allocator = allocator,
            .async_drivers = drivers,
            .owns_async_drivers = false,
            .query_limit = wizdns.runtime.limits.DEFAULT_UPSTREAM_QUERY_CONCURRENCY,
            .protocol_type = .udp,
        },
    };
}

fn makeDispatcher(allocator: std.mem.Allocator, server: *upstreams.Server) !query_mod.Dispatcher {
    return .{
        .upstream = .{ .server = server },
        .refresh_queue = try query_mod.RefreshQueue.init(std.testing.io, allocator, 8, 1),
        .allocator = allocator,
    };
}

test "query.operation: request rule error fails fast" {
    const allocator = std.testing.allocator;
    var driver = FakeAsyncDriver{ .mode = .reject, .rcode = 0 };
    var drivers = [_]async_driver_mod.AsyncDriver{driver.asDriver()};
    var server = makeServer("u-operation-request-rule-error", allocator, drivers[0..]);
    defer server.deinit();
    var dispatcher = try makeDispatcher(allocator, &server);
    defer dispatcher.refresh_queue.deinit();

    const rules = [_]config_types.Rule{.{
        .name = "bad-request-rule",
        .request = &[_]config_types.RequestRule{.{
            .match = .{ .qname = .{ .full = &[_][]const u8{"bad-request.operation.test"} } },
            .actions = &[_]config_types.Action{.{ .accept = {} }},
        }},
    }};
    var engine = try rules_mod.RuleEngine.init(rules[0..], null, allocator);
    defer engine.deinit();
    dispatcher.rules_engine = &engine;

    const query = try buildDnsQuery(allocator, 0x4701, "bad-request.operation.test", 1);
    defer allocator.free(query);

    var ctx: u8 = 0;
    var op = query_mod.operation.Operation.init();
    defer op.deinit();
    try std.testing.expectError(error.InvalidActionForPhase, op.startForwardOnly(.{
        .dispatcher = &dispatcher,
        .target = .{ .server = &server },
        .query_packet = query,
        .request_id = [_]u8{ 'R', 'E', 'Q', 'E', 'R', 'R', '0', '1' },
        .listener_name = "udp",
        .allocator = allocator,
        .completion_ctx = &ctx,
        .completion_fn = ignoreQueryCompletion,
    }));
    try std.testing.expectEqual(@as(usize, 0), driver.submit_count);
}

test "query.operation: response rule error fails fast" {
    const allocator = std.testing.allocator;
    var driver = FakeAsyncDriver{ .mode = .reject, .rcode = 0 };
    var drivers = [_]async_driver_mod.AsyncDriver{driver.asDriver()};
    var server = makeServer("u-operation-response-rule-error", allocator, drivers[0..]);
    defer server.deinit();
    var dispatcher = try makeDispatcher(allocator, &server);
    defer dispatcher.refresh_queue.deinit();
    var upstream_map = std.StringHashMap(upstreams.Upstream).init(allocator);
    defer upstream_map.deinit();
    try upstream_map.put(server.name, .{ .server = &server });
    dispatcher.upstream_map = &upstream_map;

    const rules = [_]config_types.Rule{.{
        .name = "bad-response-rule",
        .request = &[_]config_types.RequestRule{.{
            .match = .{ .qname = .{ .full = &[_][]const u8{"bad-response.operation.test"} } },
            .actions = &[_]config_types.Action{.{ .forward = .{ .upstream = server.name } }},
        }},
        .response = &[_]config_types.ResponseRule{.{
            .match = .{ .rcode = &[_][]const u8{"0"} },
            .actions = &[_]config_types.Action{.{ .forward = .{ .upstream = server.name } }},
        }},
    }};
    var engine = try rules_mod.RuleEngine.init(rules[0..], null, allocator);
    defer engine.deinit();
    dispatcher.rules_engine = &engine;

    const query = try buildDnsQuery(allocator, 0x4702, "bad-response.operation.test", 1);
    defer allocator.free(query);

    var ctx: u8 = 0;
    var op = query_mod.operation.Operation.init();
    defer op.deinit();
    var start = try op.startForwardOnly(.{
        .dispatcher = &dispatcher,
        .target = .{ .server = &server },
        .query_packet = query,
        .request_id = [_]u8{ 'R', 'E', 'S', 'E', 'R', 'R', '0', '1' },
        .listener_name = "udp",
        .allocator = allocator,
        .completion_ctx = &ctx,
        .completion_fn = ignoreQueryCompletion,
    });
    const generation = switch (start) {
        .pending_upstream => |pending| pending.request.generation,
        else => return error.UnexpectedResult,
    };
    start.deinit();

    const upstream_response = try buildAResponse(allocator, query, .{
        .owner = "bad-response.operation.test",
        .ttl = 60,
        .addr = .{ 1, 1, 1, 1 },
    });
    var result = op.resumeUpstream(generation, .{
        .ok = .{ .body = ResponseBody.allocatorOwned(allocator, upstream_response), .effective_rcode = 0 },
    });
    defer result.deinit();

    switch (result) {
        .failed => |err| try std.testing.expectEqualStrings("InvalidActionForPhase", @errorName(err)),
        else => return error.UnexpectedResult,
    }
}

test "query.operation: request reject/drop/reply finish before upstream" {
    const allocator = std.testing.allocator;
    const query = try buildDnsQuery(allocator, 0x4601, "TeRmInAl.OpErAtIoN.TeSt", 1);
    defer allocator.free(query);

    const cases = [_]struct {
        name: []const u8,
        action: config_types.Action,
        want: std.meta.Tag(query_mod.operation.StepResult),
        rcode: ?u4 = null,
    }{
        .{ .name = "reject", .action = .{ .reject = .{ .rcode = "3" } }, .want = .final_response, .rcode = 3 },
        .{ .name = "drop", .action = .{ .reject = .{ .drop = true } }, .want = .drop },
        .{ .name = "reply", .action = .{ .reply = .{ .rcode = "0" } }, .want = .final_response, .rcode = 0 },
    };

    for (cases) |case| {
        var driver = FakeAsyncDriver{ .mode = .reject, .rcode = 5 };
        var drivers = [_]async_driver_mod.AsyncDriver{driver.asDriver()};
        var server = makeServer(case.name, allocator, drivers[0..]);
        defer server.deinit();
        var dispatcher = try makeDispatcher(allocator, &server);
        defer dispatcher.refresh_queue.deinit();

        const rules = [_]config_types.Rule{.{
            .name = "terminal",
            .request = &[_]config_types.RequestRule{.{
                .match = .{ .qname = .{ .full = &[_][]const u8{"terminal.operation.test"} } },
                .actions = &[_]config_types.Action{case.action},
            }},
        }};
        var engine = try rules_mod.RuleEngine.init(rules[0..], null, allocator);
        defer engine.deinit();
        dispatcher.rules_engine = &engine;

        // A local drop has no retained request or response to allocate.
        var limited = std.testing.FailingAllocator.init(allocator, .{
            .fail_index = if (case.want == .drop) 0 else std.math.maxInt(usize),
        });
        var ctx: u8 = 0;
        var op = query_mod.operation.Operation.init();
        defer op.deinit();
        var result = try op.startForwardOnly(.{
            .dispatcher = &dispatcher,
            .target = .{ .server = &server },
            .query_packet = query,
            .request_id = [_]u8{ 'R', 'U', 'L', 'E', 'T', 'E', 'R', 'M' },
            .listener_name = "udp",
            .allocator = limited.allocator(),
            .completion_ctx = &ctx,
            .completion_fn = ignoreQueryCompletion,
        });
        defer result.deinit();

        try std.testing.expectEqual(case.want, std.meta.activeTag(result));
        if (case.rcode) |rcode| {
            const header = try dns.parseHeader(result.final_response.body.slice());
            try std.testing.expectEqual(rcode, header.rcode);
        }
        try std.testing.expectEqual(@as(usize, 0), driver.submit_count);
    }
}

test "query.operation: request forward can select named upstream" {
    const allocator = std.testing.allocator;

    var driver1 = FakeAsyncDriver{ .mode = .reject, .rcode = 5 };
    var driver2 = FakeAsyncDriver{ .mode = .reject, .rcode = 0 };
    var drivers1 = [_]async_driver_mod.AsyncDriver{driver1.asDriver()};
    var drivers2 = [_]async_driver_mod.AsyncDriver{driver2.asDriver()};
    var server1 = makeServer("u-operation-default", allocator, drivers1[0..]);
    defer server1.deinit();
    var server2 = makeServer("u-operation-named", allocator, drivers2[0..]);
    defer server2.deinit();
    var dispatcher = try makeDispatcher(allocator, &server1);
    defer dispatcher.refresh_queue.deinit();

    var upstream_map = std.StringHashMap(upstreams.Upstream).init(allocator);
    defer upstream_map.deinit();
    try upstream_map.put("named", .{ .server = &server2 });
    dispatcher.upstream_map = &upstream_map;

    const rules = [_]config_types.Rule{.{
        .name = "forward-named",
        .request = &[_]config_types.RequestRule{.{
            .match = .{ .qname = .{ .full = &[_][]const u8{"named.operation.test"} } },
            .actions = &[_]config_types.Action{.{ .forward = .{ .upstream = "named" } }},
        }},
    }};
    var engine = try rules_mod.RuleEngine.init(rules[0..], null, allocator);
    defer engine.deinit();
    dispatcher.rules_engine = &engine;

    const query = try buildDnsQuery(allocator, 0x4602, "named.operation.test", 1);
    defer allocator.free(query);

    var ctx: u8 = 0;
    var op = query_mod.operation.Operation.init();
    defer op.deinit();
    var result = try op.startForwardOnly(.{
        .dispatcher = &dispatcher,
        .target = .{ .server = &server1 },
        .query_packet = query,
        .request_id = [_]u8{ 'R', 'U', 'L', 'E', 'F', 'W', 'D', '1' },
        .listener_name = "udp",
        .allocator = allocator,
        .completion_ctx = &ctx,
        .completion_fn = ignoreQueryCompletion,
    });
    defer result.deinit();

    switch (result) {
        .pending_upstream => |pending| try std.testing.expectEqualStrings("u-operation-named", pending.target.getName()),
        else => return error.UnexpectedResult,
    }
    try std.testing.expectEqual(@as(usize, 0), driver1.submit_count);
    try std.testing.expectEqual(@as(usize, 0), driver2.submit_count);
}

test "query.operation: unresolved request forward finishes operation" {
    const allocator = std.testing.allocator;

    var driver = FakeAsyncDriver{ .mode = .reject, .rcode = 0 };
    var drivers = [_]async_driver_mod.AsyncDriver{driver.asDriver()};
    var server = makeServer("u-operation-default", allocator, drivers[0..]);
    defer server.deinit();
    var dispatcher = try makeDispatcher(allocator, &server);
    defer dispatcher.refresh_queue.deinit();
    var upstream_map = std.StringHashMap(upstreams.Upstream).init(allocator);
    defer upstream_map.deinit();
    dispatcher.upstream_map = &upstream_map;

    const rules = [_]config_types.Rule{.{
        .name = "forward-missing",
        .request = &[_]config_types.RequestRule{.{
            .match = .{ .qname = .{ .full = &[_][]const u8{"missing.operation.test"} } },
            .actions = &[_]config_types.Action{.{ .forward = .{ .upstream = "missing" } }},
        }},
    }};
    var engine = try rules_mod.RuleEngine.init(rules[0..], null, allocator);
    defer engine.deinit();
    dispatcher.rules_engine = &engine;

    const query = try buildDnsQuery(allocator, 0x4603, "missing.operation.test", 1);
    defer allocator.free(query);

    var ctx: u8 = 0;
    var op = query_mod.operation.Operation.init();
    defer op.deinit();
    var result = try op.startForwardOnly(.{
        .dispatcher = &dispatcher,
        .target = .{ .server = &server },
        .query_packet = query,
        .request_id = [_]u8{ 'R', 'U', 'L', 'E', 'M', 'I', 'S', 'S' },
        .listener_name = "udp",
        .allocator = allocator,
        .completion_ctx = &ctx,
        .completion_fn = ignoreQueryCompletion,
    });
    defer result.deinit();

    switch (result) {
        .failed => |err| try std.testing.expectEqual(error.UpstreamNotFound, err),
        else => return error.UnexpectedResult,
    }
    try std.testing.expectEqual(@as(usize, 0), driver.submit_count);

    const late_body = try allocator.dupe(u8, "late completion");
    var late = query_mod.operation.UpstreamCompletion{
        .ok = .{ .body = ResponseBody.allocatorOwned(allocator, late_body), .effective_rcode = 0 },
    };
    try std.testing.expect(!op.acceptCompletion(1, &late));
    try std.testing.expectEqual(.canceled, std.meta.activeTag(late));
}

test "query.operation: request modify forward keeps owned pending query" {
    const allocator = std.testing.allocator;
    const engine_allocator = std.heap.page_allocator;

    var driver1 = FakeAsyncDriver{ .mode = .reject, .rcode = 5 };
    var driver2 = FakeAsyncDriver{ .mode = .reject, .rcode = 0 };
    var drivers1 = [_]async_driver_mod.AsyncDriver{driver1.asDriver()};
    var drivers2 = [_]async_driver_mod.AsyncDriver{driver2.asDriver()};
    var server1 = makeServer("u-operation-modify-default", allocator, drivers1[0..]);
    defer server1.deinit();
    var server2 = makeServer("u-operation-modify-named", allocator, drivers2[0..]);
    defer server2.deinit();
    var dispatcher = try makeDispatcher(allocator, &server1);
    defer dispatcher.refresh_queue.deinit();

    var upstream_map = std.StringHashMap(upstreams.Upstream).init(allocator);
    defer upstream_map.deinit();
    try upstream_map.put("named", .{ .server = &server2 });
    dispatcher.upstream_map = &upstream_map;

    const rules = [_]config_types.Rule{.{
        .name = "modify-forward-named",
        .request = &[_]config_types.RequestRule{.{
            .match = .{ .qname = .{ .full = &[_][]const u8{"modify.operation.test"} } },
            .actions = &[_]config_types.Action{
                .{ .modify = .{ .set = .{ .edns = .{ .ecs = "1.2.3.0/24" } } } },
                .{ .forward = .{ .upstream = "named" } },
            },
        }},
    }};
    var engine = try rules_mod.RuleEngine.init(rules[0..], null, engine_allocator);
    defer engine.deinit();
    dispatcher.rules_engine = &engine;

    const query = try buildDnsQuery(allocator, 0x4607, "modify.operation.test", 1);
    defer allocator.free(query);

    var ctx: u8 = 0;
    var op = query_mod.operation.Operation.init();
    defer op.deinit();
    var result = try op.startForwardOnly(.{
        .dispatcher = &dispatcher,
        .target = .{ .server = &server1 },
        .query_packet = query,
        .request_id = [_]u8{ 'R', 'U', 'L', 'E', 'M', 'O', 'D', '1' },
        .listener_name = "udp",
        .allocator = allocator,
        .completion_ctx = &ctx,
        .completion_fn = ignoreQueryCompletion,
    });
    defer result.deinit();

    switch (result) {
        .pending_upstream => |pending| {
            try std.testing.expectEqualStrings("u-operation-modify-named", pending.target.getName());
            try std.testing.expect(pending.request.query_packet.ptr != query.ptr);
            try std.testing.expect(pending.request.query_packet.len > query.len);
            const header = try dns.parseHeader(pending.request.query_packet);
            try std.testing.expectEqual(@as(u16, 1), header.arcount);
        },
        else => return error.UnexpectedResult,
    }
    try std.testing.expectEqual(@as(usize, 0), driver1.submit_count);
    try std.testing.expectEqual(@as(usize, 0), driver2.submit_count);
}

test "query.operation: request forward to group returns pending upstream" {
    const allocator = std.testing.allocator;

    var driver = FakeAsyncDriver{ .mode = .reject, .rcode = 0 };
    var driver2 = FakeAsyncDriver{ .mode = .reject, .rcode = 0 };
    var drivers = [_]async_driver_mod.AsyncDriver{driver.asDriver()};
    var drivers2 = [_]async_driver_mod.AsyncDriver{driver2.asDriver()};
    var server = makeServer("u-operation-group-member", allocator, drivers[0..]);
    defer server.deinit();
    var server2 = makeServer("u-operation-group-member-2", allocator, drivers2[0..]);
    defer server2.deinit();
    var members = [_]upstreams.Upstream{ .{ .server = &server }, .{ .server = &server2 } };
    var group = try upstreams.Group.init(std.testing.io, "g-operation", allocator, members[0..], .round_robin);
    defer group.deinit();
    var dispatcher = try makeDispatcher(allocator, &server);
    defer dispatcher.refresh_queue.deinit();

    var upstream_map = std.StringHashMap(upstreams.Upstream).init(allocator);
    defer upstream_map.deinit();
    try upstream_map.put("group", .{ .group = &group });
    dispatcher.upstream_map = &upstream_map;

    const rules = [_]config_types.Rule{.{
        .name = "forward-group",
        .request = &[_]config_types.RequestRule{.{
            .match = .{ .qname = .{ .full = &[_][]const u8{"group.operation.test"} } },
            .actions = &[_]config_types.Action{.{ .forward = .{ .upstream = "group" } }},
        }},
    }};
    var engine = try rules_mod.RuleEngine.init(rules[0..], null, allocator);
    defer engine.deinit();
    dispatcher.rules_engine = &engine;

    const query = try buildDnsQuery(allocator, 0x4604, "group.operation.test", 1);
    defer allocator.free(query);

    var ctx: u8 = 0;
    var op = query_mod.operation.Operation.init();
    defer op.deinit();
    var result = try op.startForwardOnly(.{
        .dispatcher = &dispatcher,
        .target = .{ .server = &server },
        .query_packet = query,
        .request_id = [_]u8{ 'R', 'U', 'L', 'E', 'G', 'R', 'P', '1' },
        .listener_name = "udp",
        .allocator = allocator,
        .completion_ctx = &ctx,
        .completion_fn = ignoreQueryCompletion,
    });
    defer result.deinit();

    switch (result) {
        .pending_upstream => |pending| try std.testing.expectEqualStrings("g-operation", pending.target.getName()),
        else => return error.UnexpectedResult,
    }
    try std.testing.expectEqual(@as(usize, 0), driver.submit_count);
}

test "query.operation: response accept rule completes direct operation" {
    const allocator = std.testing.allocator;
    var driver = FakeAsyncDriver{ .mode = .reject, .rcode = 0 };
    var drivers = [_]async_driver_mod.AsyncDriver{driver.asDriver()};
    var server = makeServer("u-operation-response-rule", allocator, drivers[0..]);
    defer server.deinit();
    var dispatcher = try makeDispatcher(allocator, &server);
    defer dispatcher.refresh_queue.deinit();

    const rules = [_]config_types.Rule{.{
        .name = "with-response",
        .request = &[_]config_types.RequestRule{.{
            .match = .{ .qname = .{ .full = &[_][]const u8{"response-fallback.operation.test"} } },
            .actions = &[_]config_types.Action{.{ .forward = .{ .upstream = "named" } }},
        }},
        .response = &[_]config_types.ResponseRule{.{
            .match = .{ .rcode = &[_][]const u8{"0"} },
            .actions = &[_]config_types.Action{.{ .accept = {} }},
        }},
    }};
    var engine = try rules_mod.RuleEngine.init(rules[0..], null, allocator);
    defer engine.deinit();
    dispatcher.rules_engine = &engine;

    var upstream_map = std.StringHashMap(upstreams.Upstream).init(allocator);
    defer upstream_map.deinit();
    try upstream_map.put("named", .{ .server = &server });
    dispatcher.upstream_map = &upstream_map;

    const query = try buildDnsQuery(allocator, 0x4603, "response-fallback.operation.test", 1);
    defer allocator.free(query);

    var ctx: u8 = 0;
    var op = query_mod.operation.Operation.init();
    defer op.deinit();
    var result = try op.startForwardOnly(.{
        .dispatcher = &dispatcher,
        .target = .{ .server = &server },
        .query_packet = query,
        .request_id = [_]u8{ 'R', 'U', 'L', 'E', 'F', 'A', 'L', 'L' },
        .listener_name = "udp",
        .allocator = allocator,
        .completion_ctx = &ctx,
        .completion_fn = ignoreQueryCompletion,
    });
    defer result.deinit();

    const generation = switch (result) {
        .pending_upstream => |pending| pending.request.generation,
        else => return error.UnexpectedResult,
    };
    result.deinit();

    const upstream_response = try buildAResponse(allocator, query, .{
        .owner = "response-fallback.operation.test",
        .ttl = 60,
        .addr = .{ 4, 3, 2, 1 },
    });
    var resumed = op.resumeUpstream(generation, .{
        .ok = .{ .body = ResponseBody.allocatorOwned(allocator, upstream_response), .effective_rcode = 0 },
    });
    defer resumed.deinit();

    switch (resumed) {
        .final_response => |*resp| {
            const header = try dns.parseHeader(resp.body.slice());
            try std.testing.expectEqual(@as(u4, 0), header.rcode);
            try std.testing.expectEqual(@as(u16, 1), header.ancount);
        },
        else => return error.UnexpectedResult,
    }
    try std.testing.expectEqual(@as(usize, 0), driver.submit_count);
}

test "query.operation: response reject and drop rules complete direct operation" {
    const allocator = std.testing.allocator;
    const cases = [_]struct {
        name: []const u8,
        action: config_types.Action,
        want: std.meta.Tag(query_mod.operation.StepResult),
        rcode: ?u4 = null,
    }{
        .{ .name = "response-reject.operation.test", .action = .{ .reject = .{ .rcode = "3" } }, .want = .final_response, .rcode = 3 },
        .{ .name = "response-drop.operation.test", .action = .{ .reject = .{ .drop = true } }, .want = .drop },
    };

    for (cases) |case| {
        var driver = FakeAsyncDriver{ .mode = .reject, .rcode = 0 };
        var drivers = [_]async_driver_mod.AsyncDriver{driver.asDriver()};
        var server = makeServer(case.name, allocator, drivers[0..]);
        defer server.deinit();
        var dispatcher = try makeDispatcher(allocator, &server);
        defer dispatcher.refresh_queue.deinit();

        var upstream_map = std.StringHashMap(upstreams.Upstream).init(allocator);
        defer upstream_map.deinit();
        try upstream_map.put("named", .{ .server = &server });
        dispatcher.upstream_map = &upstream_map;

        const rules = [_]config_types.Rule{.{
            .name = "response-terminal",
            .request = &[_]config_types.RequestRule{.{
                .match = .{ .qname = .{ .full = &[_][]const u8{case.name} } },
                .actions = &[_]config_types.Action{.{ .forward = .{ .upstream = "named" } }},
            }},
            .response = &[_]config_types.ResponseRule{.{
                .match = .{ .rcode = &[_][]const u8{"0"} },
                .actions = &[_]config_types.Action{case.action},
            }},
        }};
        var engine = try rules_mod.RuleEngine.init(rules[0..], null, allocator);
        defer engine.deinit();
        dispatcher.rules_engine = &engine;

        const query = try buildDnsQuery(allocator, 0x4605, case.name, 1);
        defer allocator.free(query);

        var ctx: u8 = 0;
        var op = query_mod.operation.Operation.init();
        defer op.deinit();
        var start = try op.startForwardOnly(.{
            .dispatcher = &dispatcher,
            .target = .{ .server = &server },
            .query_packet = query,
            .request_id = [_]u8{ 'R', 'E', 'S', 'P', 'T', 'E', 'R', 'M' },
            .listener_name = "udp",
            .allocator = allocator,
            .completion_ctx = &ctx,
            .completion_fn = ignoreQueryCompletion,
        });
        const generation = switch (start) {
            .pending_upstream => |pending| pending.request.generation,
            else => return error.UnexpectedResult,
        };
        start.deinit();

        const upstream_response = try buildAResponse(allocator, query, .{
            .owner = case.name,
            .ttl = 60,
            .addr = .{ 7, 7, 7, 7 },
        });
        var resumed = op.resumeUpstream(generation, .{
            .ok = .{ .body = ResponseBody.allocatorOwned(allocator, upstream_response), .effective_rcode = 0 },
        });
        defer resumed.deinit();

        try std.testing.expectEqual(case.want, std.meta.activeTag(resumed));
        if (case.rcode) |rcode| {
            const header = try dns.parseHeader(resumed.final_response.body.slice());
            try std.testing.expectEqual(rcode, header.rcode);
        }
        try std.testing.expectEqual(@as(usize, 0), driver.submit_count);
    }
}

test "query.operation: response reply rule completes direct operation" {
    const allocator = std.testing.allocator;

    var driver = FakeAsyncDriver{ .mode = .reject, .rcode = 0 };
    var drivers = [_]async_driver_mod.AsyncDriver{driver.asDriver()};
    var server = makeServer("u-operation-response-reply", allocator, drivers[0..]);
    defer server.deinit();
    var dispatcher = try makeDispatcher(allocator, &server);
    defer dispatcher.refresh_queue.deinit();

    var upstream_map = std.StringHashMap(upstreams.Upstream).init(allocator);
    defer upstream_map.deinit();
    try upstream_map.put("named", .{ .server = &server });
    dispatcher.upstream_map = &upstream_map;

    const rules = [_]config_types.Rule{.{
        .name = "response-reply",
        .request = &[_]config_types.RequestRule{.{
            .match = .{ .qname = .{ .full = &[_][]const u8{"response-reply.operation.test"} } },
            .actions = &[_]config_types.Action{.{ .forward = .{ .upstream = "named" } }},
        }},
        .response = &[_]config_types.ResponseRule{.{
            .match = .{ .rcode = &[_][]const u8{"0"} },
            .actions = &[_]config_types.Action{.{ .reply = .{ .rcode = "0" } }},
        }},
    }};
    var engine = try rules_mod.RuleEngine.init(rules[0..], null, allocator);
    defer engine.deinit();
    dispatcher.rules_engine = &engine;

    const query = try buildDnsQuery(allocator, 0x4608, "response-reply.operation.test", 1);
    defer allocator.free(query);

    var ctx: u8 = 0;
    var op = query_mod.operation.Operation.init();
    defer op.deinit();
    var start = try op.startForwardOnly(.{
        .dispatcher = &dispatcher,
        .target = .{ .server = &server },
        .query_packet = query,
        .request_id = [_]u8{ 'R', 'E', 'S', 'P', 'R', 'P', 'L', 'Y' },
        .listener_name = "udp",
        .allocator = allocator,
        .completion_ctx = &ctx,
        .completion_fn = ignoreQueryCompletion,
    });
    const generation = switch (start) {
        .pending_upstream => |pending| pending.request.generation,
        else => return error.UnexpectedResult,
    };
    start.deinit();

    const upstream_response = try buildAResponse(allocator, query, .{
        .owner = "response-reply.operation.test",
        .ttl = 60,
        .addr = .{ 8, 8, 8, 8 },
    });
    var resumed = op.resumeUpstream(generation, .{
        .ok = .{ .body = ResponseBody.allocatorOwned(allocator, upstream_response), .effective_rcode = 0 },
    });
    defer resumed.deinit();

    switch (resumed) {
        .final_response => |*resp| {
            const header = try dns.parseHeader(resp.body.slice());
            try std.testing.expectEqual(@as(u4, 0), header.rcode);
            try std.testing.expectEqual(@as(u16, 0), header.ancount);
        },
        else => return error.UnexpectedResult,
    }
    try std.testing.expectEqual(@as(usize, 0), driver.submit_count);
}

test "query.operation: response modify accept completes direct operation" {
    const allocator = std.testing.allocator;
    const engine_allocator = std.heap.page_allocator;

    var driver = FakeAsyncDriver{ .mode = .reject, .rcode = 0 };
    var drivers = [_]async_driver_mod.AsyncDriver{driver.asDriver()};
    var server = makeServer("u-operation-response-modify", allocator, drivers[0..]);
    defer server.deinit();
    var dispatcher = try makeDispatcher(allocator, &server);
    defer dispatcher.refresh_queue.deinit();

    var upstream_map = std.StringHashMap(upstreams.Upstream).init(allocator);
    defer upstream_map.deinit();
    try upstream_map.put("named", .{ .server = &server });
    dispatcher.upstream_map = &upstream_map;

    const rules = [_]config_types.Rule{.{
        .name = "response-modify",
        .request = &[_]config_types.RequestRule{.{
            .match = .{ .qname = .{ .full = &[_][]const u8{"response-modify.operation.test"} } },
            .actions = &[_]config_types.Action{.{ .forward = .{ .upstream = "named" } }},
        }},
        .response = &[_]config_types.ResponseRule{.{
            .match = .{ .rcode = &[_][]const u8{"0"} },
            .actions = &[_]config_types.Action{
                .{ .modify = .{ .set = .{ .edns = .{ .ecs = "1.2.3.0/24" } } } },
                .{ .accept = {} },
            },
        }},
    }};
    var engine = try rules_mod.RuleEngine.init(rules[0..], null, engine_allocator);
    defer engine.deinit();
    dispatcher.rules_engine = &engine;

    const query = try buildDnsQuery(allocator, 0x4606, "response-modify.operation.test", 1);
    defer allocator.free(query);

    var ctx: u8 = 0;
    var op = query_mod.operation.Operation.init();
    defer op.deinit();
    var start = try op.startForwardOnly(.{
        .dispatcher = &dispatcher,
        .target = .{ .server = &server },
        .query_packet = query,
        .request_id = [_]u8{ 'R', 'E', 'S', 'P', 'M', 'O', 'D', '1' },
        .listener_name = "udp",
        .allocator = allocator,
        .completion_ctx = &ctx,
        .completion_fn = ignoreQueryCompletion,
    });
    const generation = switch (start) {
        .pending_upstream => |pending| pending.request.generation,
        else => return error.UnexpectedResult,
    };
    start.deinit();

    const upstream_response = try buildAResponse(allocator, query, .{
        .owner = "response-modify.operation.test",
        .ttl = 60,
        .addr = .{ 8, 8, 8, 8 },
    });
    var resumed = op.resumeUpstream(generation, .{
        .ok = .{ .body = ResponseBody.allocatorOwned(allocator, upstream_response), .effective_rcode = 0 },
    });
    defer resumed.deinit();

    switch (resumed) {
        .final_response => |*resp| {
            const header = try dns.parseHeader(resp.body.slice());
            try std.testing.expectEqual(@as(u16, 1), header.arcount);
        },
        else => return error.UnexpectedResult,
    }
    try std.testing.expectEqual(@as(usize, 0), driver.submit_count);
}

test "query.operation: response continue re-enters request phase with mark" {
    const allocator = std.testing.allocator;
    var driver = FakeAsyncDriver{ .mode = .reject, .rcode = 0 };
    var drivers = [_]async_driver_mod.AsyncDriver{driver.asDriver()};
    var server = makeServer("u-operation-response-continue", allocator, drivers[0..]);
    defer server.deinit();
    var dispatcher = try makeDispatcher(allocator, &server);
    defer dispatcher.refresh_queue.deinit();

    var upstream_map = std.StringHashMap(upstreams.Upstream).init(allocator);
    defer upstream_map.deinit();
    try upstream_map.put("named", .{ .server = &server });
    dispatcher.upstream_map = &upstream_map;

    const rules = [_]config_types.Rule{
        .{
            .name = "response-continue",
            .request = &[_]config_types.RequestRule{.{
                .match = .{ .qname = .{ .full = &[_][]const u8{"response-continue.operation.test"} } },
                .actions = &[_]config_types.Action{.{ .forward = .{ .upstream = "named" } }},
            }},
            .response = &[_]config_types.ResponseRule{.{
                .match = .{ .rcode = &[_][]const u8{"0"} },
                .actions = &[_]config_types.Action{.{ .@"continue" = .{ .mark = "retry" } }},
            }},
        },
        .{
            .name = "response-continue-reject",
            .request = &[_]config_types.RequestRule{.{
                .match = .{ .mark = "retry" },
                .actions = &[_]config_types.Action{.{ .reject = .{ .rcode = "3" } }},
            }},
        },
    };
    var engine = try rules_mod.RuleEngine.init(rules[0..], null, allocator);
    defer engine.deinit();
    dispatcher.rules_engine = &engine;

    const query = try buildDnsQuery(allocator, 0x4607, "response-continue.operation.test", 1);
    defer allocator.free(query);

    var ctx: u8 = 0;
    var op = query_mod.operation.Operation.init();
    defer op.deinit();
    var start = try op.startForwardOnly(.{
        .dispatcher = &dispatcher,
        .target = .{ .server = &server },
        .query_packet = query,
        .request_id = [_]u8{ 'R', 'E', 'S', 'P', 'C', 'O', 'N', 'T' },
        .listener_name = "udp",
        .allocator = allocator,
        .completion_ctx = &ctx,
        .completion_fn = ignoreQueryCompletion,
    });
    const generation = switch (start) {
        .pending_upstream => |pending| pending.request.generation,
        else => return error.UnexpectedResult,
    };
    start.deinit();

    const upstream_response = try buildAResponse(allocator, query, .{
        .owner = "response-continue.operation.test",
        .ttl = 60,
        .addr = .{ 8, 8, 4, 4 },
    });
    var result = op.resumeUpstream(generation, .{
        .ok = .{ .body = ResponseBody.allocatorOwned(allocator, upstream_response), .effective_rcode = 0 },
    });
    defer result.deinit();

    switch (result) {
        .final_response => |*resp| {
            const header = try dns.parseHeader(resp.body.slice());
            try std.testing.expectEqual(@as(u4, 3), header.rcode);
        },
        else => return error.UnexpectedResult,
    }
    try std.testing.expectEqual(@as(usize, 0), driver.submit_count);
}

test "query.operation: response continue can return second pending upstream" {
    try checkSecondPending(.plain);
    try checkSecondPending(.cached);
    try checkSecondPending(.modified);
}

fn checkSecondPending(mode: enum { plain, cached, modified }) !void {
    const allocator = std.testing.allocator;

    var first_driver = FakeAsyncDriver{ .mode = .reject, .rcode = 0 };
    var next_driver = FakeAsyncDriver{ .mode = .reject, .rcode = 0 };
    var first_drivers = [_]async_driver_mod.AsyncDriver{first_driver.asDriver()};
    var next_drivers = [_]async_driver_mod.AsyncDriver{next_driver.asDriver()};
    var first_server = makeServer("u-operation-response-continue-first", allocator, first_drivers[0..]);
    defer first_server.deinit();
    var next_server = makeServer("u-operation-response-continue-next", allocator, next_drivers[0..]);
    defer next_server.deinit();
    var dispatcher = try makeDispatcher(allocator, &first_server);
    defer dispatcher.refresh_queue.deinit();

    const options = @import("../../support/cache_options.zig").make(4, 1024 * 1024);
    if (mode == .cached) dispatcher.packet_cache = try wizdns.cache.PacketCache.init(allocator, options);
    defer if (dispatcher.packet_cache) |cache| cache.deinit();
    if (mode == .cached) dispatcher.response_cache = try wizdns.cache.ResponseCache.init(allocator, options);
    defer if (dispatcher.response_cache) |cache| cache.deinit();

    var upstream_map = std.StringHashMap(upstreams.Upstream).init(allocator);
    defer upstream_map.deinit();
    try upstream_map.put("first", .{ .server = &first_server });
    try upstream_map.put("next", .{ .server = &next_server });
    dispatcher.upstream_map = &upstream_map;

    const next_actions = [_]config_types.Action{
        .{ .modify = .{ .set = .{ .edns = .{ .ecs = "1.2.3.0/24" } } } },
        .{ .forward = .{ .upstream = "next" } },
    };
    const rules = [_]config_types.Rule{
        .{
            .name = "response-continue-first",
            .request = &[_]config_types.RequestRule{.{
                .match = .{ .qname = .{ .full = &[_][]const u8{"response-continue-forward.operation.test"} } },
                .actions = &[_]config_types.Action{.{ .forward = .{ .upstream = "first" } }},
            }},
            .response = &[_]config_types.ResponseRule{.{
                .match = .{ .rcode = &[_][]const u8{"0"} },
                .actions = &[_]config_types.Action{.{ .@"continue" = .{ .mark = "retry" } }},
            }},
        },
        .{
            .name = "response-continue-next",
            .request = &[_]config_types.RequestRule{.{
                .match = .{ .mark = "retry" },
                .actions = if (mode == .modified) &next_actions else next_actions[1..],
            }},
        },
    };
    var engine = try rules_mod.RuleEngine.init(rules[0..], null, allocator);
    defer engine.deinit();
    dispatcher.rules_engine = &engine;

    const query = try buildDnsQuery(allocator, 0x4609, if (mode == .cached) "Response-Continue-Forward.Operation.Test" else "response-continue-forward.operation.test", 1);
    defer allocator.free(query);

    var ctx: u8 = 0;
    var op = query_mod.operation.Operation.init();
    defer op.deinit();
    var start = try op.startForwardOnly(.{
        .dispatcher = &dispatcher,
        .target = .{ .server = &first_server },
        .query_packet = query,
        .request_id = [_]u8{ 'R', 'E', 'S', 'P', 'C', 'N', 'T', '2' },
        .listener_name = "udp",
        .allocator = allocator,
        .completion_ctx = &ctx,
        .completion_fn = ignoreQueryCompletion,
    });
    const first_generation = switch (start) {
        .pending_upstream => |pending| blk: {
            try std.testing.expectEqual(mode == .cached, op.original_request.?.has_lower_tail);
            try std.testing.expectEqualStrings("u-operation-response-continue-first", pending.target.getName());
            break :blk pending.request.generation;
        },
        else => return error.UnexpectedResult,
    };
    start.deinit();

    const first_response = try buildAResponse(allocator, query, .{
        .owner = "response-continue-forward.operation.test",
        .ttl = 60,
        .addr = .{ 1, 1, 1, 1 },
    });
    var continued = op.resumeUpstream(first_generation, .{
        .ok = .{ .body = ResponseBody.allocatorOwned(allocator, first_response), .effective_rcode = 0 },
    });
    const second_generation = switch (continued) {
        .pending_upstream => |pending| blk: {
            try std.testing.expectEqualStrings("u-operation-response-continue-next", pending.target.getName());
            const owned = op.pending_query.?;
            if (mode == .cached) {
                try std.testing.expectEqual(op.original_request.?.packet_cache_key.?.ptr, owned.packet_cache_key.?.ptr);
                try std.testing.expectEqualSlices(u8, owned.storage, owned.response_cache_key.?);
                const keys = wizdns.internals.query_cache_key;
                _ = try keys.response("unrelated.test", 1, 1, "udp", "other", 1, query, .stream);
                try std.testing.expectEqualSlices(u8, try keys.response("response-continue-forward.operation.test", 1, 1, "udp", pending.target.getName(), 1, query, .datagram), owned.response_cache_key.?);
            } else if (mode == .plain) try std.testing.expectEqual(0, owned.storage.len);
            if (mode == .modified) {
                try std.testing.expectEqualSlices(u8, query, op.original_request.?.packet);
                try std.testing.expectEqual(1, (try dns.parseHeader(pending.request.query_packet)).arcount);
                try std.testing.expectEqual(owned.storage.ptr, pending.request.query_packet.ptr);
            } else {
                try std.testing.expectEqual(op.original_request.?.packet.ptr, pending.request.query_packet.ptr);
                try std.testing.expectEqual(op.original_request.?.name.ptr, pending.request.name.ptr);
            }
            try std.testing.expect(pending.request.generation != first_generation);
            break :blk pending.request.generation;
        },
        else => return error.UnexpectedResult,
    };
    continued.deinit();

    const second_response = try buildAResponse(allocator, query, .{
        .owner = "response-continue-forward.operation.test",
        .ttl = 60,
        .addr = .{ 2, 2, 2, 2 },
    });
    var final = op.resumeUpstream(second_generation, .{
        .ok = .{ .body = ResponseBody.allocatorOwned(allocator, second_response), .effective_rcode = 0 },
    });
    defer final.deinit();

    switch (final) {
        .final_response => |*resp| {
            const header = try dns.parseHeader(resp.body.slice());
            try std.testing.expectEqual(@as(u4, 0), header.rcode);
            try std.testing.expectEqual(@as(u16, 1), header.ancount);
        },
        else => return error.UnexpectedResult,
    }
    try std.testing.expectEqual(@as(usize, 0), first_driver.submit_count);
    try std.testing.expectEqual(@as(usize, 0), next_driver.submit_count);
}

test "query.pipeline: forwards request directly when no rules or caches are configured" {
    const allocator = std.testing.allocator;
    var driver = FakeAsyncDriver{ .mode = .reject, .rcode = 5 };
    var drivers = [_]async_driver_mod.AsyncDriver{driver.asDriver()};
    var server = makeServer("u1", allocator, drivers[0..]);
    defer server.deinit();
    var dispatcher = try makeDispatcher(allocator, &server);
    defer dispatcher.refresh_queue.deinit();

    const query = try buildDnsQuery(allocator, 0x1234, "dispatcher.unit.test", 1);
    defer allocator.free(query);

    const response = (try queryBlockingAllocWithIdCancelable(&dispatcher, query, allocator, "req-1", "udp", null, null)) orelse return error.TestExpectedHit;
    defer {
        var owned_response = response;
        owned_response.deinit();
    }

    const header = try dns.parseHeader(response.body.slice());
    try std.testing.expectEqual(@as(u4, 5), header.rcode);
    try std.testing.expectEqual(@as(usize, 1), driver.submit_count);
}

test "query.pipeline: canceled request does not reach upstream" {
    const allocator = std.testing.allocator;
    var driver = FakeAsyncDriver{ .mode = .reject, .rcode = 5 };
    var drivers = [_]async_driver_mod.AsyncDriver{driver.asDriver()};
    var server = makeServer("u-cancel", allocator, drivers[0..]);
    defer server.deinit();
    var dispatcher = try makeDispatcher(allocator, &server);
    defer dispatcher.refresh_queue.deinit();

    const query = try buildDnsQuery(allocator, 0x1234, "cancel.unit.test", 1);
    defer allocator.free(query);

    var cancel_flag = wizdns.runtime.async_query_types.CancelFlag.init(true);
    try std.testing.expectError(
        error.Canceled,
        queryBlockingAllocWithIdCancelable(&dispatcher, query, allocator, "req-cancel", "udp", null, &cancel_flag),
    );
    try std.testing.expectEqual(@as(usize, 0), driver.submit_count);
}

test "query.pipeline: invalid upstream response is rejected" {
    const allocator = std.testing.allocator;
    var driver = FakeAsyncDriver{ .mode = .raw, .raw_body = "bad" };
    var drivers = [_]async_driver_mod.AsyncDriver{driver.asDriver()};
    var server = makeServer("u1", allocator, drivers[0..]);
    defer server.deinit();
    var dispatcher = try makeDispatcher(allocator, &server);
    defer dispatcher.refresh_queue.deinit();

    const query = try buildDnsQuery(allocator, 0x2345, "invalid.dispatcher.test", 1);
    defer allocator.free(query);

    try std.testing.expectError(error.InvalidUpstreamResponse, queryBlockingAllocWithIdCancelable(&dispatcher, query, allocator, "req-2", "udp", null, null));
    try std.testing.expectEqual(@as(usize, 1), driver.submit_count);
}

test "query.pipeline: upstream response with mismatched question is rejected" {
    const allocator = std.testing.allocator;
    const query = try buildDnsQuery(allocator, 0x4321, "mismatch.dispatcher.test", 1);
    defer allocator.free(query);

    const other_query = try buildDnsQuery(allocator, 0x4321, "other.dispatcher.test", 1);
    defer allocator.free(other_query);

    const mismatched_response = try dns.buildRejectResponse(other_query, 3, allocator);
    defer allocator.free(mismatched_response);

    var driver = FakeAsyncDriver{ .mode = .raw, .raw_body = mismatched_response };
    var drivers = [_]async_driver_mod.AsyncDriver{driver.asDriver()};
    var server = makeServer("u1", allocator, drivers[0..]);
    defer server.deinit();
    var dispatcher = try makeDispatcher(allocator, &server);
    defer dispatcher.refresh_queue.deinit();

    try std.testing.expectError(error.InvalidUpstreamResponse, queryBlockingAllocWithIdCancelable(&dispatcher, query, allocator, "req-2b", "udp", null, null));
    try std.testing.expectEqual(@as(usize, 1), driver.submit_count);
}

test "query.pipeline: upstream response with mismatched id is rejected" {
    const allocator = std.testing.allocator;
    const query = try buildDnsQuery(allocator, 0x4322, "id-mismatch.dispatcher.test", 1);
    defer allocator.free(query);

    const mismatched_response = try dns.buildRejectResponse(query, 3, allocator);
    defer allocator.free(mismatched_response);
    std.mem.writeInt(u16, mismatched_response[0..2], 0x9999, .big);

    var driver = FakeAsyncDriver{ .mode = .raw, .raw_body = mismatched_response };
    var drivers = [_]async_driver_mod.AsyncDriver{driver.asDriver()};
    var server = makeServer("u1", allocator, drivers[0..]);
    defer server.deinit();
    var dispatcher = try makeDispatcher(allocator, &server);
    defer dispatcher.refresh_queue.deinit();

    try std.testing.expectError(error.InvalidUpstreamResponse, queryBlockingAllocWithIdCancelable(&dispatcher, query, allocator, "req-id-mismatch", "udp", null, null));
    try std.testing.expectEqual(@as(usize, 1), driver.submit_count);
}

test "query.pipeline: response reject_rcode overrides upstream response" {
    const allocator = std.testing.allocator;

    var driver = FakeAsyncDriver{ .mode = .reject, .rcode = 0 };
    var drivers = [_]async_driver_mod.AsyncDriver{driver.asDriver()};
    var server = makeServer("u1", allocator, drivers[0..]);
    defer server.deinit();
    var dispatcher = try makeDispatcher(allocator, &server);
    defer dispatcher.refresh_queue.deinit();

    var upstream_map = std.StringHashMap(upstreams.Upstream).init(allocator);
    defer upstream_map.deinit();
    const default_up: upstreams.Upstream = .{ .server = &server };
    try upstream_map.put("u1", default_up);
    dispatcher.upstream_map = &upstream_map;

    const rules = [_]config_types.Rule{.{
        .name = "r1",
        .request = &[_]config_types.RequestRule{.{
            .match = .{ .qname = .{ .full = &[_][]const u8{"override.dispatcher.test"} } },
            .actions = &[_]config_types.Action{.{ .forward = .{ .upstream = "u1" } }},
        }},
        .response = &[_]config_types.ResponseRule{.{
            .match = .{ .rcode = &[_][]const u8{"0"} },
            .actions = &[_]config_types.Action{.{ .reject = .{ .rcode = "3" } }},
        }},
    }};
    var engine = try rules_mod.RuleEngine.init(rules[0..], null, allocator);
    defer engine.deinit();
    dispatcher.rules_engine = &engine;

    const query = try buildDnsQuery(allocator, 0x4001, "override.dispatcher.test", 1);
    defer allocator.free(query);

    const response = (try queryBlockingAllocWithIdCancelable(&dispatcher, query, allocator, "req-override", "udp", null, null)) orelse return error.TestExpectedResponse;
    defer {
        var owned_response = response;
        owned_response.deinit();
    }

    const hdr = try dns.parseHeader(response.body.slice());
    try std.testing.expectEqual(@as(u4, 3), hdr.rcode);
    try std.testing.expectEqual(@as(usize, 1), driver.submit_count);
}

test "query.pipeline: response modify packet is owned by query allocator" {
    const allocator = std.testing.allocator;
    const engine_allocator = std.heap.page_allocator;

    var driver = FakeAsyncDriver{ .mode = .reject, .rcode = 0 };
    var drivers = [_]async_driver_mod.AsyncDriver{driver.asDriver()};
    var server = makeServer("u1", allocator, drivers[0..]);
    defer server.deinit();
    var dispatcher = try makeDispatcher(allocator, &server);
    defer dispatcher.refresh_queue.deinit();

    var upstream_map = std.StringHashMap(upstreams.Upstream).init(allocator);
    defer upstream_map.deinit();
    const default_up: upstreams.Upstream = .{ .server = &server };
    try upstream_map.put("u1", default_up);
    dispatcher.upstream_map = &upstream_map;

    const rules = [_]config_types.Rule{.{
        .name = "r1",
        .request = &[_]config_types.RequestRule{.{
            .match = .{ .qname = .{ .full = &[_][]const u8{"modify.dispatcher.test"} } },
            .actions = &[_]config_types.Action{.{ .forward = .{ .upstream = "u1" } }},
        }},
        .response = &[_]config_types.ResponseRule{.{
            .match = .{ .rcode = &[_][]const u8{"0"} },
            .actions = &[_]config_types.Action{
                .{ .modify = .{ .set = .{ .edns = .{ .ecs = "1.2.3.0/24" } } } },
                .{ .accept = {} },
            },
        }},
    }};
    var engine = try rules_mod.RuleEngine.init(rules[0..], null, engine_allocator);
    defer engine.deinit();
    dispatcher.rules_engine = &engine;

    const query = try buildDnsQuery(allocator, 0x4004, "modify.dispatcher.test", 1);
    defer allocator.free(query);

    const response = (try queryBlockingAllocWithIdCancelable(&dispatcher, query, allocator, "req-modify-owner", "udp", null, null)) orelse return error.TestExpectedResponse;
    defer {
        var owned_response = response;
        owned_response.deinit();
    }

    const hdr = try dns.parseHeader(response.body.slice());
    try std.testing.expectEqual(@as(u16, 1), hdr.arcount);
}

test "query.pipeline: response modify then reject does not double free modified packet" {
    const allocator = std.testing.allocator;

    var driver = FakeAsyncDriver{ .mode = .reject, .rcode = 0 };
    var drivers = [_]async_driver_mod.AsyncDriver{driver.asDriver()};
    var server = makeServer("u1", allocator, drivers[0..]);
    defer server.deinit();
    var dispatcher = try makeDispatcher(allocator, &server);
    defer dispatcher.refresh_queue.deinit();

    var upstream_map = std.StringHashMap(upstreams.Upstream).init(allocator);
    defer upstream_map.deinit();
    const default_up: upstreams.Upstream = .{ .server = &server };
    try upstream_map.put("u1", default_up);
    dispatcher.upstream_map = &upstream_map;

    const rules = [_]config_types.Rule{.{
        .name = "r1",
        .request = &[_]config_types.RequestRule{.{
            .match = .{ .qname = .{ .full = &[_][]const u8{"modify-reject.dispatcher.test"} } },
            .actions = &[_]config_types.Action{.{ .forward = .{ .upstream = "u1" } }},
        }},
        .response = &[_]config_types.ResponseRule{.{
            .match = .{ .rcode = &[_][]const u8{"0"} },
            .actions = &[_]config_types.Action{
                .{ .modify = .{ .set = .{ .edns = .{ .ecs = "1.2.3.0/24" } } } },
                .{ .reject = .{ .rcode = "3" } },
            },
        }},
    }};
    var engine = try rules_mod.RuleEngine.init(rules[0..], null, allocator);
    defer engine.deinit();
    dispatcher.rules_engine = &engine;

    const query = try buildDnsQuery(allocator, 0x4005, "modify-reject.dispatcher.test", 1);
    defer allocator.free(query);

    const response = (try queryBlockingAllocWithIdCancelable(&dispatcher, query, allocator, "req-modify-reject", "udp", null, null)) orelse return error.TestExpectedResponse;
    defer {
        var owned_response = response;
        owned_response.deinit();
    }

    const hdr = try dns.parseHeader(response.body.slice());
    try std.testing.expectEqual(@as(u4, 3), hdr.rcode);
}

test "query.pipeline: response continue re-enters request phase with mark" {
    const allocator = std.testing.allocator;

    var driver = FakeAsyncDriver{ .mode = .reject, .rcode = 0 };
    var drivers = [_]async_driver_mod.AsyncDriver{driver.asDriver()};
    var server = makeServer("u1", allocator, drivers[0..]);
    defer server.deinit();
    var dispatcher = try makeDispatcher(allocator, &server);
    defer dispatcher.refresh_queue.deinit();

    var upstream_map = std.StringHashMap(upstreams.Upstream).init(allocator);
    defer upstream_map.deinit();
    const default_up: upstreams.Upstream = .{ .server = &server };
    try upstream_map.put("u1", default_up);
    dispatcher.upstream_map = &upstream_map;

    const rules = [_]config_types.Rule{
        .{
            .name = "r1",
            .request = &[_]config_types.RequestRule{.{
                .match = .{ .qname = .{ .full = &[_][]const u8{"continue.dispatcher.test"} } },
                .actions = &[_]config_types.Action{.{ .forward = .{ .upstream = "u1" } }},
            }},
            .response = &[_]config_types.ResponseRule{.{
                .match = .{ .rcode = &[_][]const u8{"0"} },
                .actions = &[_]config_types.Action{.{ .@"continue" = .{ .mark = "rm" } }},
            }},
        },
        .{
            .name = "r2",
            .request = &[_]config_types.RequestRule{.{
                .match = .{ .@"and" = &[_]config_types.RequestMatch{
                    .{ .mark = "rm" },
                    .{ .qname = .{ .full = &[_][]const u8{"continue.dispatcher.test"} } },
                } },
                .actions = &[_]config_types.Action{.{ .reject = .{ .rcode = "3" } }},
            }},
        },
    };
    var engine = try rules_mod.RuleEngine.init(rules[0..], null, allocator);
    defer engine.deinit();
    dispatcher.rules_engine = &engine;

    const query = try buildDnsQuery(allocator, 0x4003, "CoNtInUe.DiSpAtChEr.TeSt", 1);
    defer allocator.free(query);

    const response = (try queryBlockingAllocWithIdCancelable(&dispatcher, query, allocator, "req-continue", "udp", null, null)) orelse return error.TestExpectedResponse;
    defer {
        var owned_response = response;
        owned_response.deinit();
    }

    const hdr = try dns.parseHeader(response.body.slice());
    try std.testing.expectEqual(@as(u4, 3), hdr.rcode);
    try std.testing.expectEqual(@as(usize, 1), driver.submit_count);
}

test "query.operation: unchanged original request shares pending storage without another allocation" {
    const allocator = std.testing.allocator;
    var driver = FakeAsyncDriver{ .mode = .reject, .rcode = 5 };
    var drivers = [_]async_driver_mod.AsyncDriver{driver.asDriver()};
    var server = makeServer("rollback", allocator, drivers[0..]);
    defer server.deinit();
    var dispatcher = try makeDispatcher(allocator, &server);
    defer dispatcher.refresh_queue.deinit();
    var upstream_map = std.StringHashMap(upstreams.Upstream).init(allocator);
    defer upstream_map.deinit();
    try upstream_map.put("rollback", .{ .server = &server });
    dispatcher.upstream_map = &upstream_map;
    const rules = [_]config_types.Rule{.{
        .name = "with_response",
        .request = &.{.{
            .match = .{ .listener = &.{"udp"} },
            .actions = &.{.{ .forward = .{ .upstream = "rollback" } }},
        }},
        .response = &.{.{
            .match = .{ .rcode = &.{"NOERROR"} },
            .actions = &.{.{ .accept = {} }},
        }},
    }};
    var engine = try rules_mod.RuleEngine.init(&rules, null, allocator);
    defer engine.deinit();
    dispatcher.rules_engine = &engine;
    const query = try buildDnsQuery(allocator, 0x4602, "rollback.operation.test", 1);
    defer allocator.free(query);
    var limited = std.testing.FailingAllocator.init(allocator, .{ .fail_index = 1 });
    var ctx: u8 = 0;
    var op = query_mod.operation.Operation.init();
    defer op.deinit();
    var step = try op.startForwardOnly(.{
        .dispatcher = &dispatcher,
        .target = .{ .server = &server },
        .query_packet = query,
        .request_id = "ROLLBACK".*,
        .listener_name = "udp",
        .allocator = limited.allocator(),
        .completion_ctx = &ctx,
        .completion_fn = ignoreQueryCompletion,
    });
    defer step.deinit();
    try std.testing.expect(step == .pending_upstream);
    try std.testing.expect(!limited.has_induced_failure);
    try std.testing.expect(op.pending_query.?.storage.len == 0);
    try std.testing.expectEqual(op.original_request.?.packet.ptr, op.pending_query.?.packet.ptr);
    try std.testing.expectEqual(@as(usize, 0), driver.submit_count);
}
