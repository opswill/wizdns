// query/operation.zig - continuation query contract

const std = @import("std");
const compat_atomic = @import("../platform/mod.zig").compat.atomic;
const response_body_mod = @import("../runtime/response_body.zig");
const upstream_mod = @import("../upstream/mod.zig");
const upstream_async = upstream_mod.async_operation;
const dns_packet = @import("../wire/dns/mod.zig");
const edns_mod = dns_packet.edns;
const cache_key = @import("cache_key.zig");
const cache_mod = @import("../cache/mod.zig");
const response_commit = @import("response_commit.zig");
const refresh_queue = @import("refresh_queue.zig");
const pipeline = @import("pipeline.zig");
const query_metrics = @import("metrics.zig");
const operation_state = @import("operation_state.zig");
const request_match = @import("../rules/request_match.zig");
const rules_engine_mod = @import("../rules/engine.zig");
const platform = @import("../platform/mod.zig");
const metrics_registry = @import("../observability/metrics_registry.zig");
const logger = @import("../observability/logger.zig");
const dns_resolve = platform.compat.dns_resolve;
const MAX_CONTINUE_ITERATIONS: usize = 128;
const SCOPE = "query.operation";

pub const ResponseBody = response_body_mod.ResponseBody;
pub const UpstreamCompletion = upstream_async.UpstreamCompletion;

pub const FinalResponse = struct {
    body: ResponseBody,

    pub fn deinit(self: *FinalResponse) void {
        self.body.deinit();
    }
};

pub const PendingUpstream = struct {
    target: upstream_mod.Upstream,
    request: upstream_async.AsyncSubmitRequest,
};

pub const StartInput = struct {
    dispatcher: ?*pipeline.Dispatcher = null,
    target: upstream_mod.Upstream,
    query_packet: []const u8,
    request_id: [8]u8,
    listener_name: ?[]const u8 = null,
    source_addr: ?dns_resolve.Address = null,
    allocator: std.mem.Allocator,
    completion_ctx: *anyopaque,
    completion_fn: upstream_async.CompletionFn,
    deadline_ns: ?u64 = null,
    transport_profile: cache_key.TransportProfile = .datagram,
    refresh: ?*refresh_queue.RefreshRequest = null,
    record_client_metrics: bool = true,
    /// Written during start only. The listener owns the destination.
    udp_payload_size: ?*u16 = null,
};

pub const StepResult = union(enum) {
    final_response: FinalResponse,
    drop,
    pending_upstream: PendingUpstream,
    failed: anyerror,

    pub fn deinit(self: *StepResult) void {
        switch (self.*) {
            .final_response => |*resp| resp.deinit(),
            .drop, .pending_upstream, .failed => {},
        }
        self.* = .drop;
    }
};

pub const SubmitStepResult = union(enum) {
    submitted,
    ready: StepResult,
};

const State = enum(u8) {
    idle,
    pending,
    completing,
    completed,
    canceled,
};

const ForwardState = operation_state.ForwardState;
const OwnedQuery = operation_state.OwnedQuery;
const OriginalRequest = operation_state.OriginalRequest;
const RequestEvalResult = rules_engine_mod.RuleEngine.RequestEvalResult;

const PendingGeneration = union(enum) {
    current: u64,
    continuation: usize,
};

const ForwardStepInput = struct {
    dispatcher: ?*pipeline.Dispatcher,
    allocator: std.mem.Allocator,
    listener_name: ?[]const u8,
    request_id: [8]u8,
    original: ForwardState,
    lower_name: []const u8,
    wire_name_len: u8,
    request_header: dns_packet.DnsHeader,
    opt: edns_mod.parser.Summary,
    deadline_ns: ?u64,
    completion_ctx: *anyopaque,
    completion_fn: upstream_async.CompletionFn,
    generation: PendingGeneration,
    transport_profile: cache_key.TransportProfile,
    source_addr: ?dns_resolve.Address,
    policy_epoch: u64,
};

fn noteStartMetrics(input: StartInput, listener_idx: ?usize, qname: []const u8, qtype: u16) void {
    if (!input.record_client_metrics) return;
    if (metrics_registry.metricsCollector()) |collector| {
        collector.noteRequestByIndex(listener_idx, input.source_addr, qtype);
        collector.observeRequestSize(input.query_packet.len);
        collector.observeDomainSampled(qname);
    }
}

fn noteDurationMetrics(listener_idx: ?usize, started_ns: u64) void {
    if (started_ns == 0) return;
    if (metrics_registry.metricsCollector()) |collector| {
        collector.observeRequestDurationByIndex(listener_idx, platform.compat.time.monotonicNs() -| started_ns);
    }
}

pub const Operation = struct {
    pub const UpstreamCancelSink = struct {
        ctx: *anyopaque,
        publish: *const fn (*anyopaque, upstream_async.CancelData) bool,
    };

    state: std.atomic.Value(u8) = std.atomic.Value(u8).init(@backingInt(State.idle)),
    generation: compat_atomic.Value(u64) = compat_atomic.Value(u64).init(0),
    upstream_mutex: std.Io.Mutex = .init,
    upstream_has_state: std.atomic.Value(bool) = .init(false),
    upstream_op: upstream_async.AsyncOperation = .noop(),
    upstream_published: bool = false,
    upstream_cancel_claimed: bool = false,
    upstream_cancel_sink: ?UpstreamCancelSink = null,
    dispatcher: ?*pipeline.Dispatcher = null,
    request_id: [8]u8 = @splat(0),
    pending_query: ?OwnedQuery = null,
    original_request: ?OriginalRequest = null,
    refresh: ?*refresh_queue.RefreshRequest = null,
    continue_count: usize = 0,
    metrics_started_ns: u64 = 0,
    metrics_listener_idx: ?usize = null,
    record_client_metrics: bool = true,
    metrics_recorded: std.atomic.Value(bool) = std.atomic.Value(bool).init(false),

    pub fn init() Operation {
        return .{};
    }

    pub fn beginPending(self: *Operation) !u64 {
        const next = self.generation.fetchAdd(1, .acq_rel) + 1;
        self.clearPendingQueryPacket();
        self.clearOriginalRequest();
        self.resetUpstream();
        self.dispatcher = null;
        self.refresh = null;
        self.request_id = @as([8]u8, @splat(0));
        self.continue_count = 0;

        var current: State = @fromBackingInt(@intCast(self.state.load(.acquire)));
        while (true) switch (current) {
            .idle, .completed => {
                if (self.state.cmpxchgWeak(
                    @backingInt(current),
                    @backingInt(State.pending),
                    .acq_rel,
                    .acquire,
                )) |actual| {
                    current = @fromBackingInt(@intCast(actual));
                    continue;
                }
                return next;
            },
            .canceled => return error.Canceled,
            .pending, .completing => {
                self.state.store(@backingInt(State.pending), .release);
                return next;
            },
        };
    }

    fn beginContinuationPending(self: *Operation) !u64 {
        // Mutate state while still exclusively in .completing, then publish .pending via CAS
        // so concurrent prepareCancel() never races on upstream fields or misses cancellation.
        if (self.state.load(.acquire) != @backingInt(State.completing)) return error.Canceled;
        self.clearPendingQueryPacket();
        self.resetUpstream();
        const next = self.generation.fetchAdd(1, .acq_rel) + 1;
        if (self.state.cmpxchgStrong(
            @backingInt(State.completing),
            @backingInt(State.pending),
            .acq_rel,
            .acquire,
        ) != null) return error.Canceled;
        return next;
    }

    fn forwardRequest(
        self: *Operation,
        input: *const ForwardStepInput,
        marks: *request_match.MarkList,
        edns_opt: ?edns_mod.EdnsOpt,
    ) !StepResult {
        const dispatcher = input.dispatcher orelse return self.finishForwardStep(input, input.original, null);
        const engine = dispatcher.rules_engine orelse return self.finishForwardStep(input, input.original, null);
        var context = request_match.RequestMatchContext{
            .listener_name = input.listener_name,
            .query_domain = input.original.name,
            .query_domain_lower = input.lower_name,
            .query_type = input.original.qtype,
            .request_id = input.request_id[0..],
            .result_allocator = input.allocator,
            .marks = marks,
            .resource_manager = engine.resource_manager,
            .request_packet = input.original.packet,
            .request_header = input.request_header,
            .request_edns = edns_opt,
            .source_addr = input.source_addr,
        };
        const start_index = switch (input.generation) {
            .current => null,
            .continuation => |index| index,
        };
        var result = try dispatcher.evaluateRequestPhase(&context, start_index, input.request_id[0..]);
        defer result.deinit(input.allocator);

        var forward = input.original;
        forward.matched_rule_index = result.matched_rule_index;
        var actual_name_buf: [dns_packet.name.MAX_PRESENTATION_BYTES]u8 = undefined;
        var modified: ?dns_packet.ParsedRequestView = null;
        if (result.modified_packet) |packet| {
            forward.packet = packet;
            const actual = try dns_packet.parseRequestWithHeaderIntoBuffer(packet, &actual_name_buf);
            modified = actual;
            forward.name = actual.name;
            forward.qtype = actual.qtype;
            forward.qclass = actual.class;
        }

        if (try self.applyRequestAction(dispatcher, input, &result, &forward)) |step| return step;
        return self.finishForwardStep(input, forward, modified);
    }

    fn applyRequestAction(
        self: *Operation,
        dispatcher: *const pipeline.Dispatcher,
        input: *const ForwardStepInput,
        eval_result: *RequestEvalResult,
        forward: *ForwardState,
    ) !?StepResult {
        const allocator = input.allocator;
        const request_id = input.request_id;
        const log_name = input.original.name;
        const log_qtype = input.original.qtype;
        return switch (eval_result.action) {
            .forward => |forward_target| blk: {
                forward.cache_allowed = eval_result.cache_allowed;
                forward.target = dispatcher.resolveForwardTarget(forward_target, eval_result.forward_target_index) catch |err| {
                    query_metrics.logCompletion(request_id[0..], log_name, log_qtype, "servfail", "-", 0);
                    break :blk .{ .failed = err };
                };
                break :blk null;
            },
            .reject_drop => {
                query_metrics.logCompletion(request_id[0..], log_name, log_qtype, "rejected_drop", "-", 0);
                return .drop;
            },
            .reject_rcode => |rcode| {
                const response = try dns_packet.buildRejectResponse(forward.packet, rcode, allocator);
                self.noteFinalResponse(input.listener_name, response.len, rcode & 0xf);
                query_metrics.logCompletion(request_id[0..], log_name, log_qtype, "rejected_rcode", "-", response.len);
                return .{ .final_response = .{ .body = ResponseBody.allocatorOwned(allocator, response) } };
            },
            .reply_response => |response| {
                eval_result.action = .{ .reject_drop = {} };
                self.noteFinalPacket(input.listener_name, response);
                query_metrics.logCompletion(request_id[0..], log_name, log_qtype, "reply", "-", response.len);
                return .{ .final_response = .{ .body = ResponseBody.allocatorOwned(allocator, response) } };
            },
        };
    }

    fn finishForwardStep(self: *Operation, input: *const ForwardStepInput, forward: ForwardState, modified: ?dns_packet.ParsedRequestView) !StepResult {
        const target = forward.target.?;
        const engine = if (input.dispatcher) |d| d.rules_engine else null;
        const has_response = engine != null and engine.?.hasResponseRules(forward.matched_rule_index);
        var cache_context: ?cache_key.Context = null;
        if (input.dispatcher) |dispatcher| {
            if (dispatcher.cache) |store| {
                const context = cache_key.Context{
                    .opt = if (modified) |m| m.opt else input.opt,
                    .arcount = if (modified) |m| m.header.arcount else input.request_header.arcount,
                    .wire_len = if (modified) |m| m.wire_name_len else input.wire_name_len,
                    .fold_case = modified != null or input.original.name.ptr != input.lower_name.ptr,
                    .qclass = forward.qclass,
                    .transport = input.transport_profile,
                };
                // A response reply reads the original flags and Question, never the edited OPT.
                const question_end = dns_packet.framing.HEADER_BYTES + @as(usize, input.wire_name_len) + 4;
                const original_safe = modified == null or (input.wire_name_len != 0 and
                    context.wire_len == input.wire_name_len and
                    std.mem.eql(u8, input.original.packet[2..4], forward.packet[2..4]) and
                    std.mem.eql(u8, input.original.packet[dns_packet.framing.HEADER_BYTES..question_end], forward.packet[dns_packet.framing.HEADER_BYTES..question_end]) and
                    input.request_header.arcount == @as(u16, @intFromBool(input.opt.rdata_start != 0)));
                const eligible = forward.cache_allowed and original_safe and input.policy_epoch == cache_mod.policy_epoch.current();
                const key = if (eligible) context.encode(forward.packet, forward.qtype, input.listener_name, target.getName(), forward.matched_rule_index) catch null else null;
                if (key) |bytes| {
                    if (self.refresh) |request| {
                        if (std.mem.eql(u8, request.cache_key, bytes)) cache_context = context;
                    } else {
                        cache_context = context;
                        if (try store.lookup(bytes, forward.packet, input.policy_epoch, input.allocator)) |hit| {
                            if (hit.is_stale or hit.needs_prefetch) enqueueRefresh(dispatcher, input, bytes, hit);
                            const header = dns_packet.parseHeader(hit.packet) catch unreachable;
                            self.noteFinalResponse(input.listener_name, hit.packet.len, header.rcode);
                            query_metrics.logCompletion(input.request_id[0..], input.original.name, input.original.qtype, "cached", target.getName(), hit.packet.len);
                            return .{ .final_response = .{ .body = ResponseBody.allocatorOwned(input.allocator, hit.packet) } };
                        }
                    }
                } else if (self.refresh == null) store.noteBypass();
            }
        }

        // Earlier routes can still continue to the triggering route.
        if (self.refresh != null and cache_context == null and !has_response) return .drop;
        const generation_value = switch (input.generation) {
            .current => |generation| generation,
            .continuation => try self.beginContinuationPending(),
        };
        const preserve = input.generation == .current and has_response;
        const lower_tail = if (preserve and input.original.name.ptr != input.lower_name.ptr) input.lower_name else "";
        self.pending_query = try OwnedQuery.init(input.allocator, .{
            .borrowed_original = if (input.generation == .continuation and modified == null) &self.original_request.? else null,
            .packet = forward.packet,
            .name = forward.name,
            .cache_context = cache_context,
            .qtype = forward.qtype,
            .target_name = target.getName(),
            .listener_name = input.listener_name,
            .matched_rule_index = forward.matched_rule_index,
            .lower_tail = if (modified == null) lower_tail else "",
            .policy_epoch = input.policy_epoch,
        });
        if (preserve) try self.storeOriginalRequest(input, modified == null, lower_tail);
        const owned = self.pending_query.?;

        return .{ .pending_upstream = .{
            .target = target,
            .request = .{
                .name = owned.name,
                .qtype = owned.qtype,
                .query_packet = owned.packet,
                .request_id = input.request_id,
                .deadline_ns = input.deadline_ns,
                .generation = generation_value,
                .completion_ctx = input.completion_ctx,
                .completion_fn = input.completion_fn,
            },
        } };
    }

    pub fn startForwardOnly(self: *Operation, input: StartInput) !StepResult {
        if (input.udp_payload_size) |size| size.* = 512;
        if (self.isCanceled()) return .drop;
        self.beginMetrics(input.listener_name, input.record_client_metrics);

        var name_buf: [dns_packet.name.MAX_PRESENTATION_BYTES]u8 = undefined;
        const parsed = dns_packet.parseRequestWithHeaderIntoBuffer(input.query_packet, name_buf[0..]) catch |err| {
            self.recordDuration();
            if (err == error.NotQuery) return .drop;
            if (input.query_packet.len >= dns_packet.framing.HEADER_BYTES) {
                const response_rcode = if (err == error.UnsupportedOpcode) dns_packet.rcode.NOTIMP else dns_packet.rcode.FORMERR;
                const response = dns_packet.buildHeaderOnlyResponse(input.query_packet, response_rcode, input.allocator) catch |build_err|
                    return .{ .failed = build_err };
                self.noteFinalResponse(input.listener_name, response.len, response_rcode);
                return .{ .final_response = .{ .body = ResponseBody.allocatorOwned(input.allocator, response) } };
            }
            return .{ .failed = err };
        };
        const generation_value = self.beginPending() catch return .drop;
        self.refresh = input.refresh;
        const policy_epoch = if (input.refresh) |request| request.policy_epoch else cache_mod.policy_epoch.current();
        self.dispatcher = input.dispatcher;
        self.request_id = input.request_id;
        errdefer self.finishCompletion();

        var lower_name_buf: [dns_packet.name.MAX_PRESENTATION_BYTES]u8 = undefined;
        const normalized_name = if (dns_packet.name.hasUpperAscii(parsed.name))
            std.ascii.lowerString(lower_name_buf[0..parsed.name.len], parsed.name)
        else
            parsed.name;
        noteStartMetrics(input, self.metrics_listener_idx, normalized_name, parsed.qtype);
        const edns_opt = parsed.opt.view(input.query_packet);
        if (edns_opt) |opt| {
            if (input.udp_payload_size) |size| size.* = @max(512, opt.udp_size);
            if (opt.version != 0) {
                const response = try dns_packet.buildBadVersResponse(input.query_packet, input.allocator);
                self.noteFinalResponse(input.listener_name, response.len, 16);
                self.finishCompletion();
                return .{ .final_response = .{ .body = ResponseBody.allocatorOwned(input.allocator, response) } };
            }
        }
        var marks: request_match.MarkList = .empty;
        defer marks.deinit(input.allocator);
        const step = try self.forwardRequest(&.{
            .dispatcher = input.dispatcher,
            .allocator = input.allocator,
            .listener_name = input.listener_name,
            .request_id = input.request_id,
            .original = .{
                .target = input.target,
                .packet = input.query_packet,
                .name = parsed.name,
                .qtype = parsed.qtype,
                .qclass = parsed.class,
            },
            .lower_name = normalized_name,
            .wire_name_len = parsed.wire_name_len,
            .request_header = parsed.header,
            .opt = parsed.opt,
            .deadline_ns = input.deadline_ns,
            .completion_ctx = input.completion_ctx,
            .completion_fn = input.completion_fn,
            .generation = .{ .current = generation_value },
            .transport_profile = input.transport_profile,
            .source_addr = input.source_addr,
            .policy_epoch = policy_epoch,
        }, &marks, edns_opt);
        if (step != .pending_upstream) {
            self.finishCompletion();
        } else if (self.original_request) |*original| {
            original.marks = marks;
            marks = .empty;
        }
        return step;
    }

    pub fn startAndSubmitForwardOnly(self: *Operation, input: StartInput) !SubmitStepResult {
        return self.submitStep(try self.startForwardOnly(input));
    }

    pub fn submitStep(self: *Operation, step_in: StepResult) !SubmitStepResult {
        var step = step_in;
        switch (step) {
            .pending_upstream => |pending| {
                defer step.deinit();
                try self.submitPendingUpstream(pending);
                return .submitted;
            },
            else => return .{ .ready = step },
        }
    }

    pub fn submitPendingUpstream(self: *Operation, pending: PendingUpstream) !void {
        if (pending.request.generation != self.generation.load(.acquire)) return error.StaleOperation;
        errdefer self.finishCompletion();
        if (self.isCanceled()) return error.Canceled;
        var request = pending.request;
        request.operation_sink = .{ .ctx = self, .publish = publishUpstreamThunk };
        _ = try pending.target.submitAsync(request);
    }

    pub fn deinit(self: *Operation) void {
        self.clearPendingQueryPacket();
        self.clearOriginalRequest();
    }

    pub fn cancel(self: *Operation) void {
        var cancel_data = self.prepareCancel() orelse return;
        cancel_data.cancel();
    }

    /// Moves cancellation off owners that may be released by a synchronous completion.
    pub fn prepareCancel(self: *Operation) ?upstream_async.CancelData {
        var current: State = @fromBackingInt(@intCast(self.state.load(.acquire)));
        while (true) switch (current) {
            .idle, .pending, .completing => {
                if (self.state.cmpxchgWeak(
                    @backingInt(current),
                    @backingInt(State.canceled),
                    .acq_rel,
                    .acquire,
                )) |actual| {
                    current = @fromBackingInt(@intCast(actual));
                    continue;
                }
                break;
            },
            .completed, .canceled => return null,
        };
        self.recordDuration();
        return switch (current) {
            .pending => blk: {
                self.upstream_mutex.lockUncancelable(std.Options.debug_io);
                defer self.upstream_mutex.unlock(std.Options.debug_io);
                if (!self.upstream_published or self.upstream_cancel_claimed) break :blk null;
                self.upstream_cancel_claimed = true;
                break :blk self.upstream_op.cancelDataCopy();
            },
            .idle, .completing, .completed, .canceled => null,
        };
    }

    pub fn publishUpstream(self: *Operation, upstream_op: upstream_async.AsyncOperation) bool {
        self.upstream_mutex.lockUncancelable(std.Options.debug_io);
        self.upstream_op = upstream_op;
        self.upstream_published = true;
        self.upstream_has_state.store(true, .release);
        const cancel_after_publish = self.isCanceled() and !self.upstream_cancel_claimed;
        if (cancel_after_publish) self.upstream_cancel_claimed = true;
        const cancel_sink = self.upstream_cancel_sink;
        const cancel_data = self.upstream_op.cancelDataCopy();
        self.upstream_mutex.unlock(std.Options.debug_io);
        const sink_cancel = if (cancel_sink) |sink| sink.publish(sink.ctx, cancel_data) else false;
        return cancel_after_publish or sink_cancel;
    }

    pub fn setUpstreamCancelSink(self: *Operation, sink: UpstreamCancelSink) void {
        self.upstream_cancel_sink = sink;
    }

    fn publishUpstreamThunk(ctx: *anyopaque, upstream_op: upstream_async.AsyncOperation) bool {
        const self: *Operation = @ptrCast(@alignCast(ctx));
        return self.publishUpstream(upstream_op);
    }

    pub fn acceptCompletion(self: *Operation, generation: u64, completion: *UpstreamCompletion) bool {
        if (generation != self.generation.load(.acquire)) {
            completion.deinit();
            return false;
        }

        const pending = @backingInt(State.pending);
        const completing = @backingInt(State.completing);
        if (self.state.cmpxchgStrong(pending, completing, .acq_rel, .acquire) != null) {
            completion.deinit();
            return false;
        }
        return true;
    }

    pub fn resumeUpstream(self: *Operation, generation: u64, completion_in: UpstreamCompletion) StepResult {
        var completion = completion_in;
        if (!self.acceptCompletion(generation, &completion)) return .drop;
        var keep_pending = false;
        defer if (!keep_pending) self.finishCompletion();

        return switch (completion) {
            .ok => |*ok| blk: {
                const upstream_effective_rcode = ok.effective_rcode;
                var layout = ok.layout;
                var body = ResponseBody.moveFrom(&ok.body);
                completion.deinit();
                if (self.pending_query) |owned| {
                    if (self.dispatcher) |d| {
                        if (d.rules_engine) |engine| {
                            if (engine.hasResponseRules(owned.matched_rule_index)) {
                                if (dns_packet.parseHeader(body.slice())) |header| {
                                    var response_eval = engine.evaluateResponseWithLayout(
                                        body.slice(),
                                        header,
                                        if (self.original_request) |orig| orig.packet else owned.packet,
                                        self.request_id[0..],
                                        owned.matched_rule_index,
                                        owned.allocator,
                                        layout,
                                    ) catch |err| {
                                        body.deinit();
                                        break :blk .{ .failed = err };
                                    };
                                    defer response_eval.deinit(owned.allocator);

                                    if (response_eval.continue_from_index) |next_idx| {
                                        body.deinit();
                                        if (response_eval.continue_mark) |mark| {
                                            self.appendMark(mark) catch |err| break :blk .{ .failed = err };
                                        }
                                        const continued = self.continueRequest(d, next_idx) catch |err|
                                            if (err == error.Canceled) StepResult.drop else StepResult{ .failed = err };
                                        if (continued == .pending_upstream) keep_pending = true;
                                        break :blk continued;
                                    }

                                    var final_body = ResponseBody.moveFrom(&body);
                                    // ECS, address and TTL edits preserve the validated extended RCODE.
                                    if (response_eval.modified_packet) |modified| {
                                        final_body.deinit();
                                        final_body = ResponseBody.allocatorOwned(owned.allocator, modified);
                                        layout = null;
                                        response_eval.modified_packet = null;
                                    }

                                    if (response_eval.action) |action| switch (action) {
                                        .reject_drop => {
                                            final_body.deinit();
                                            query_metrics.logCompletion(self.request_id[0..], owned.name, owned.qtype, "rejected_drop", owned.target_name, 0);
                                            break :blk .drop;
                                        },
                                        .reject_rcode => |rcode| {
                                            final_body.deinit();
                                            const reject_resp = dns_packet.buildRejectResponse(owned.packet, rcode, owned.allocator) catch |err| break :blk .{ .failed = err };
                                            self.noteFinalResponse(owned.listener_name, reject_resp.len, rcode & 0xf);
                                            query_metrics.logCompletion(self.request_id[0..], owned.name, owned.qtype, "rejected_rcode", owned.target_name, reject_resp.len);
                                            break :blk .{ .final_response = .{ .body = ResponseBody.allocatorOwned(owned.allocator, reject_resp) } };
                                        },
                                        .reply_response => |response| {
                                            response_eval.action = null;
                                            final_body.deinit();
                                            response_commit.storeFinal(d, &owned, response_eval.cache_allowed, response, null, self.refresh, self.request_id[0..]);
                                            self.noteFinalPacket(owned.listener_name, response);
                                            query_metrics.logCompletion(self.request_id[0..], owned.name, owned.qtype, "reply", owned.target_name, response.len);
                                            break :blk .{ .final_response = .{ .body = ResponseBody.allocatorOwned(owned.allocator, response) } };
                                        },
                                        .forward => {
                                            final_body.deinit();
                                            query_metrics.logCompletion(self.request_id[0..], owned.name, owned.qtype, "servfail", owned.target_name, 0);
                                            break :blk .{ .failed = error.InvalidActionForPhase };
                                        },
                                    };

                                    response_commit.accept(d, final_body.slice(), layout, upstream_effective_rcode, &owned, response_eval.cache_allowed, self.refresh, self.request_id[0..], self.record_client_metrics, self.metrics_listener_idx);
                                    break :blk .{ .final_response = .{ .body = final_body } };
                                } else |err| {
                                    body.deinit();
                                    break :blk .{ .failed = err };
                                }
                            }
                        }
                        response_commit.accept(d, body.slice(), layout, upstream_effective_rcode, &owned, true, self.refresh, self.request_id[0..], self.record_client_metrics, self.metrics_listener_idx);
                    }
                }
                break :blk .{ .final_response = .{ .body = body } };
            },
            .failed, .rejected => |err| .{ .failed = err },
            .canceled => blk: {
                if (self.refresh) |request| request.outcome = .canceled;
                break :blk .drop;
            },
        };
    }

    pub fn finishCompletion(self: *Operation) void {
        self.clearPendingQueryPacket();
        self.clearOriginalRequest();
        self.recordDuration();
        var current: State = @fromBackingInt(@intCast(self.state.load(.acquire)));
        while (true) switch (current) {
            .pending, .completing => {
                if (self.state.cmpxchgWeak(
                    @backingInt(current),
                    @backingInt(State.completed),
                    .acq_rel,
                    .acquire,
                )) |actual| {
                    current = @fromBackingInt(@intCast(actual));
                    continue;
                }
                return;
            },
            .idle, .completed, .canceled => return,
        };
    }

    pub fn isCanceled(self: *const Operation) bool {
        return self.state.load(.acquire) == @backingInt(State.canceled);
    }

    fn storeOriginalRequest(self: *Operation, input: *const ForwardStepInput, shared: bool, lower_tail: []const u8) !void {
        const pending = &self.pending_query.?;
        const original = input.original;
        const storage = if (shared) pending.storage else try std.mem.concat(input.allocator, u8, &.{ original.packet, original.name, lower_tail });
        const packet = storage[0..original.packet.len];
        const owned_name = storage[packet.len..][0..original.name.len];
        // OriginalRequest owns the immutable backing; pending borrows until continuation clears it.
        if (shared) pending.storage = &.{};
        self.original_request = .{
            .allocator = input.allocator,
            .storage = storage,
            .packet = packet,
            .name = owned_name,
            .qtype = original.qtype,
            .qclass = original.qclass,
            .opt = input.opt,
            .header = input.request_header,
            .wire_name_len = input.wire_name_len,
            .has_lower_tail = lower_tail.len != 0,
            .listener_name = input.listener_name,
            .source_addr = input.source_addr,
            .completion_ctx = input.completion_ctx,
            .completion_fn = input.completion_fn,
            .deadline_ns = input.deadline_ns,
            .transport_profile = input.transport_profile,
            .policy_epoch = input.policy_epoch,
        };
    }

    fn appendMark(self: *Operation, mark: []const u8) !void {
        const original = &(self.original_request orelse return error.MissingOriginalRequest);
        try original.marks.put(original.allocator, mark, {});
    }

    fn continueRequest(self: *Operation, dispatcher: *pipeline.Dispatcher, continue_from_index: usize) !StepResult {
        self.continue_count += 1;
        if (self.continue_count > MAX_CONTINUE_ITERATIONS) return error.TooManyContinueIterations;

        var original = &(self.original_request orelse return error.MissingOriginalRequest);
        const allocator = original.allocator;
        const edns_opt = original.opt.view(original.packet);
        const query_domain_lower = if (original.has_lower_tail) original.storage[original.storage.len - original.name.len ..] else original.name;

        return self.forwardRequest(&.{
            .dispatcher = dispatcher,
            .allocator = allocator,
            .listener_name = original.listener_name,
            .request_id = self.request_id,
            .original = .{
                .target = dispatcher.upstream,
                .packet = original.packet,
                .name = original.name,
                .qtype = original.qtype,
                .qclass = original.qclass,
            },
            .request_header = original.header,
            .lower_name = query_domain_lower,
            .wire_name_len = original.wire_name_len,
            .opt = original.opt,
            .deadline_ns = original.deadline_ns,
            .completion_ctx = original.completion_ctx,
            .completion_fn = original.completion_fn,
            .generation = .{ .continuation = continue_from_index },
            .transport_profile = original.transport_profile,
            .source_addr = original.source_addr,
            .policy_epoch = original.policy_epoch,
        }, &original.marks, edns_opt);
    }

    fn beginMetrics(self: *Operation, listener_name: ?[]const u8, record_client_metrics: bool) void {
        self.record_client_metrics = record_client_metrics;
        if (record_client_metrics) {
            if (metrics_registry.metricsCollector()) |collector| {
                self.metrics_started_ns = platform.compat.time.monotonicNs();
                self.metrics_listener_idx = collector.resolveListenerIndex(listener_name);
            } else {
                self.metrics_started_ns = 0;
                self.metrics_listener_idx = null;
            }
        } else {
            self.metrics_started_ns = 0;
            self.metrics_listener_idx = null;
        }
        self.metrics_recorded.store(false, .release);
    }

    fn noteFinalPacket(self: *const Operation, listener_name: ?[]const u8, response_packet: []const u8) void {
        _ = listener_name;
        const header = dns_packet.parseHeader(response_packet) catch return;
        self.noteFinalResponse(null, response_packet.len, header.rcode);
    }

    fn noteFinalResponse(self: *const Operation, listener_name: ?[]const u8, response_size: usize, effective_rcode: u16) void {
        _ = listener_name;
        if (self.record_client_metrics) query_metrics.noteFinalResponseByIndex(self.metrics_listener_idx, response_size, effective_rcode);
    }

    fn recordDuration(self: *Operation) void {
        if (self.metrics_recorded.swap(true, .acq_rel)) return;
        noteDurationMetrics(self.metrics_listener_idx, self.metrics_started_ns);
    }

    fn resetUpstream(self: *Operation) void {
        if (!self.upstream_has_state.load(.acquire)) return;
        self.upstream_mutex.lockUncancelable(std.Options.debug_io);
        self.upstream_op = .noop();
        self.upstream_published = false;
        self.upstream_cancel_claimed = false;
        self.upstream_has_state.store(false, .release);
        self.upstream_mutex.unlock(std.Options.debug_io);
    }

    fn clearPendingQueryPacket(self: *Operation) void {
        if (self.pending_query) |owned| {
            owned.deinit();
            self.pending_query = null;
        }
    }

    fn clearOriginalRequest(self: *Operation) void {
        if (self.original_request) |*original| {
            original.deinit();
            self.original_request = null;
        }
    }
};

fn enqueueRefresh(dispatcher: *pipeline.Dispatcher, input: *const ForwardStepInput, key: []const u8, hit: cache_mod.packet_store.LookupResult) void {
    dispatcher.refresh_queue.put(.{
        .cache_key = key,
        .query_packet = input.original.packet,
        .policy_epoch = input.policy_epoch,
        .generation = hit.generation,
        .listener_name = input.listener_name,
        .source_addr = input.source_addr,
        .transport_profile = input.transport_profile,
        .refresh_timeout_ms = hit.refresh_timeout_ms,
    }) catch |err| {
        if (err == error.DuplicateRefresh or err == error.QueueFull) return;
        logger.warnWithId(SCOPE, &input.request_id, "缓存刷新入队失败: error={s}", .{@errorName(err)});
    };
}
