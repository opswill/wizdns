// ingress/doh/request/execute.zig - DoH validation/decode/async submit kernel.

const std = @import("std");
const pipeline = @import("../../../query/pipeline.zig");
const query_operation = @import("../../../query/operation.zig");
const upstream_operation = @import("../../../upstream/async_operation.zig");
const logger = @import("../../../observability/logger.zig");
const async_query_types = @import("../../../runtime/async_query_types.zig");
const ResponseBody = @import("../../../runtime/response_body.zig").ResponseBody;
const platform = @import("../../../platform/mod.zig");
const types = @import("types.zig");
const decode = @import("decode.zig");
const errors = @import("errors.zig");
const response_types = @import("../response/types.zig");
const validate_mod = @import("validate.zig");
const dns_packet = @import("../../../wire/dns/mod.zig");

const SCOPE = "ingress.doh.request";
const dns_resolve = platform.compat.dns_resolve;

pub const PendingOp = DirectContext;
pub const UpstreamCompletionCallback = *const fn (*anyopaque, *PendingOp, u64, upstream_operation.UpstreamCompletion) void;

pub const ResumeStep = union(enum) {
    pending_upstream: query_operation.PendingUpstream,
    final: async_query_types.AsyncQueryResult,
};

const DirectContext = struct {
    allocator: std.mem.Allocator,
    refs: std.atomic.Value(usize) = std.atomic.Value(usize).init(1),
    delivery_mutex: std.Io.Mutex = .init,
    delivery_started: bool = false,
    operation: query_operation.Operation = query_operation.Operation.init(),
    request_id: [8]u8,
    query_packet: []u8,
    callback_context: *anyopaque,
    upstream_completion_callback: UpstreamCompletionCallback,
    cancel_flag: ?*async_query_types.CancelFlag,

    fn create(input: ExecuteInput, prepared: *types.PreparedQuery) !*DirectContext {
        const ctx = try input.allocator.create(DirectContext);
        errdefer input.allocator.destroy(ctx);
        const query_packet = switch (prepared.ownership) {
            .allocator_owned => blk: {
                const owned = @constCast(prepared.bytes);
                prepared.markTransferred();
                break :blk owned;
            },
            .borrowed => try input.allocator.dupe(u8, prepared.bytes),
            .transferred => unreachable,
        };

        ctx.* = .{
            .allocator = input.allocator,
            .request_id = input.request_id,
            .query_packet = query_packet,
            .callback_context = input.callback_context,
            .upstream_completion_callback = input.upstream_completion_callback,
            .cancel_flag = if (input.cancel_flag) |flag| flag.retain() else null,
        };
        return ctx;
    }

    fn release(self: *DirectContext) void {
        if (self.refs.fetchSub(1, .acq_rel) != 1) return;
        self.operation.deinit();
        self.allocator.free(self.query_packet);
        self.allocator.destroy(self);
    }

    fn retain(self: *DirectContext) void {
        _ = self.refs.fetchAdd(1, .acq_rel);
    }

    fn retainCancel(ctx: *anyopaque) void {
        const self: *DirectContext = @ptrCast(@alignCast(ctx));
        self.retain();
    }

    fn releaseCancel(ctx: *anyopaque) void {
        const self: *DirectContext = @ptrCast(@alignCast(ctx));
        self.release();
    }

    fn cancel(ctx: *anyopaque) void {
        const self: *DirectContext = @ptrCast(@alignCast(ctx));
        self.operation.cancel();
    }

    /// Runs on the listener/poller owner thread to advance an upstream completion without re-entering upstream owner.
    pub fn resumeOnOwner(self: *DirectContext, generation: u64, completion: upstream_operation.UpstreamCompletion) ResumeStep {
        if (async_query_types.CancelFlag.isCanceled(self.cancel_flag)) {
            var dropped = completion;
            dropped.deinit();
            return .{ .final = .{
                .kind = .failed,
                .request_id = self.request_id,
                .input_query = self.query_packet,
                .err = error.Canceled,
            } };
        }
        var step = self.operation.resumeUpstream(generation, completion);
        if (step == .pending_upstream) return .{ .pending_upstream = step.pending_upstream };
        return .{ .final = self.takeResult(&step) };
    }

    fn takeResult(self: *DirectContext, step: *query_operation.StepResult) async_query_types.AsyncQueryResult {
        defer step.deinit();
        var result = async_query_types.AsyncQueryResult{
            .kind = .drop,
            .request_id = self.request_id,
            .input_query = self.query_packet,
        };
        switch (step.*) {
            .final_response => |*resp| {
                result.kind = .ok;
                result.response_body = ResponseBody.moveFrom(&resp.body);
            },
            .drop => {},
            .failed => |err| {
                result.kind = .failed;
                result.err = err;
            },
            .pending_upstream => unreachable,
        }
        return result;
    }

    pub fn submitPendingOnOwner(self: *DirectContext, pending: query_operation.PendingUpstream) !void {
        try self.operation.submitPendingUpstream(pending);
    }

    pub fn finishOnOwner(self: *DirectContext) void {
        self.delivery_mutex.lockUncancelable(std.Options.debug_io);
        self.delivery_started = true;
        if (self.cancel_flag) |flag| {
            flag.detachCancel(self);
            flag.release();
            self.cancel_flag = null;
        }
        self.delivery_mutex.unlock(std.Options.debug_io);
        self.release();
    }

    pub fn discardOnOwner(self: *DirectContext, completion: upstream_operation.UpstreamCompletion) void {
        var dropped = completion;
        dropped.deinit();
        self.finishOnOwner();
    }
};

pub const ExecuteInput = struct {
    allocator: std.mem.Allocator,
    dispatcher: *pipeline.Dispatcher,
    listener_name: []const u8,
    source_addr: dns_resolve.Address,
    request_id: [8]u8,
    request: types.DoHRequestView,
    cancel_flag: ?*async_query_types.CancelFlag = null,
    post_ownership: types.QueryOwnership,
    get_decode_scratch: ?[]u8 = null,
    callback_context: *anyopaque,
    upstream_completion_callback: UpstreamCompletionCallback,
    inline_callback_context: *anyopaque,
    inline_result_callback: async_query_types.ResultCallback,
};

pub const ExecuteResult = union(enum) {
    submitted,
    local_response: response_types.DoHResponse,
};

pub fn execute(input: ExecuteInput) ExecuteResult {
    const validated = validate_mod.validateRequestMeta(.{
        .method = input.request.method,
        .path = input.request.path,
        .content_type = input.request.content_type,
    }) catch |err| {
        return .{ .local_response = errors.validationErrorResponse(err, input.request.protocol == .http3) };
    };

    var prepared = decode.prepareDnsQueryWithGetScratch(input.allocator, .{
        .protocol = input.request.protocol,
        .method = validated.method,
        .path = validated.path,
        .content_type = input.request.content_type,
        .body = input.request.body,
    }, input.post_ownership, input.get_decode_scratch) catch |err| {
        return .{ .local_response = switch (err) {
            error.OutOfMemory => response_types.busy(),
            error.InvalidDoHRequest => response_types.textError(400, "invalid doh request"),
        } };
    };
    const header = dns_packet.parseHeader(prepared.bytes) catch {
        prepared.deinit(input.allocator);
        return .{ .local_response = response_types.textError(400, "invalid doh request") };
    };
    if (header.qr != 0) {
        prepared.deinit(input.allocator);
        return .{ .local_response = response_types.textError(400, "invalid doh request") };
    }

    submitDirect(input, &prepared) catch |err| {
        prepared.deinit(input.allocator);
        if (err == error.QueueFull) {
            logger.warnWithId(SCOPE, &input.request_id, "查询队列已满: protocol={s} action=return_503", .{input.request.protocol.asSlice()});
        } else {
            logger.errWithId(SCOPE, &input.request_id, "提交查询任务失败: protocol={s} error={s}", .{ input.request.protocol.asSlice(), @errorName(err) });
        }
        return .{ .local_response = response_types.busy() };
    };

    return .submitted;
}

fn submitDirect(input: ExecuteInput, prepared: *types.PreparedQuery) !void {
    const ctx = try DirectContext.create(input, prepared);
    errdefer ctx.finishOnOwner();
    ctx.retain();
    defer ctx.release();

    var submit_result = try ctx.operation.startAndSubmitForwardOnly(.{
        .dispatcher = input.dispatcher,
        .target = input.dispatcher.upstream,
        .query_packet = ctx.query_packet,
        .request_id = input.request_id,
        .listener_name = input.listener_name,
        .source_addr = input.source_addr,
        .transport_profile = .stream,
        .allocator = input.allocator,
        .completion_ctx = @ptrCast(ctx),
        .completion_fn = onDirectUpstreamCompletion,
    });

    switch (submit_result) {
        .submitted => {
            var attach_flag: ?*async_query_types.CancelFlag = null;
            ctx.delivery_mutex.lockUncancelable(std.Options.debug_io);
            if (!ctx.delivery_started) {
                if (ctx.cancel_flag) |flag| attach_flag = flag.retain();
            }
            ctx.delivery_mutex.unlock(std.Options.debug_io);

            if (attach_flag) |flag| {
                defer flag.release();
                // attach may synchronously cancel and complete, so it runs outside delivery_mutex.
                flag.attachCancel(ctx, DirectContext.cancel, DirectContext.retainCancel, DirectContext.releaseCancel);
                ctx.delivery_mutex.lockUncancelable(std.Options.debug_io);
                if (ctx.delivery_started) flag.detachCancel(ctx);
                ctx.delivery_mutex.unlock(std.Options.debug_io);
            }
        },
        .ready => |*step| {
            defer ctx.finishOnOwner();
            if (async_query_types.CancelFlag.isCanceled(ctx.cancel_flag)) {
                step.deinit();
                step.* = .{ .failed = error.Canceled };
            }
            input.inline_result_callback(input.inline_callback_context, ctx.takeResult(step));
        },
    }
}

fn onDirectUpstreamCompletion(ctx_ptr: *anyopaque, generation: u64, completion: upstream_operation.UpstreamCompletion) void {
    const ctx: *DirectContext = @ptrCast(@alignCast(ctx_ptr));
    ctx.upstream_completion_callback(ctx.callback_context, ctx, generation, completion);
}
