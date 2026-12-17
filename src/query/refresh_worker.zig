// Refreshes stale cache entries through the normal query operation.

const std = @import("std");
const logger = @import("../observability/logger.zig");
const upstream_async = @import("../upstream/async_operation.zig");
const operation_mod = @import("operation.zig");
const pipeline = @import("pipeline.zig");
const refresh_queue = @import("refresh_queue.zig");
const platform = @import("../platform/mod.zig");

const SCOPE = "query.refresh";

const RefreshContext = struct {
    allocator: std.mem.Allocator,
    dispatcher: *pipeline.Dispatcher,
    request: refresh_queue.RefreshRequest,
    request_id: [8]u8,
    operation: operation_mod.Operation = operation_mod.Operation.init(),
    active_token: ?refresh_queue.RefreshQueue.ActiveOperationToken = null,
    state_mutex: std.Io.Mutex = .init,
    callback_depth: usize = 0,
    submit_returned: bool = false,
    completed: bool = false,

    fn destroy(self: *RefreshContext) void {
        const queue = &self.dispatcher.refresh_queue;
        const token = self.active_token;
        self.operation.deinit();
        queue.complete(&self.request);
        self.allocator.destroy(self);
        // Keep shutdown blocked until all callback-owned memory has been released.
        if (token) |active_token| queue.unregisterActiveOperation(active_token);
    }

    fn enterCallback(self: *RefreshContext) void {
        self.state_mutex.lockUncancelable(std.Options.debug_io);
        self.callback_depth += 1;
        self.state_mutex.unlock(std.Options.debug_io);
    }

    fn leaveCallback(self: *RefreshContext, completed: bool) bool {
        self.state_mutex.lockUncancelable(std.Options.debug_io);
        defer self.state_mutex.unlock(std.Options.debug_io);
        if (completed) self.completed = true;
        self.callback_depth -= 1;
        return self.completed and self.submit_returned and self.callback_depth == 0;
    }

    fn markSubmitReturned(self: *RefreshContext, completed: bool) bool {
        self.state_mutex.lockUncancelable(std.Options.debug_io);
        defer self.state_mutex.unlock(std.Options.debug_io);
        self.submit_returned = true;
        if (completed) self.completed = true;
        return self.completed and self.callback_depth == 0;
    }
};

pub fn processRefreshQueue(dispatcher: *pipeline.Dispatcher) void {
    var processed: usize = 0;
    while (processed < dispatcher.refresh_queue.active_limit) : (processed += 1) {
        var request = dispatcher.refresh_queue.get() orelse break;
        var request_id: [8]u8 = undefined;
        logger.generateRequestId(&request_id);
        submit(dispatcher, &request, request_id) catch |err| {
            logger.warnWithId(SCOPE, &request_id, "缓存刷新提交失败: error={s}", .{@errorName(err)});
            dispatcher.refresh_queue.complete(&request);
        };
    }
}

fn submit(dispatcher: *pipeline.Dispatcher, request: *refresh_queue.RefreshRequest, request_id: [8]u8) !void {
    const ctx = try dispatcher.allocator.create(RefreshContext);
    errdefer dispatcher.allocator.destroy(ctx);
    ctx.* = .{
        .allocator = dispatcher.allocator,
        .dispatcher = dispatcher,
        .request = request.*,
        .request_id = request_id,
    };
    errdefer ctx.operation.deinit();

    const token = dispatcher.refresh_queue.registerActiveOperation();
    ctx.active_token = token;
    errdefer dispatcher.refresh_queue.unregisterActiveOperation(token);
    ctx.operation.setUpstreamCancelSink(.{ .ctx = ctx, .publish = publishCancel });

    var result = try ctx.operation.startAndSubmitForwardOnly(.{
        .dispatcher = dispatcher,
        .target = request.target_upstream,
        .query_packet = request.query_packet,
        .request_id = request_id,
        .listener_name = if (request.listener_name.len == 0) null else request.listener_name,
        .source_addr = request.source_addr,
        .transport_profile = request.transport_profile,
        .allocator = dispatcher.allocator,
        .completion_ctx = ctx,
        .completion_fn = onCompletion,
        .deadline_ns = platform.compat.time.monotonicNs() +| @as(u64, request.refresh_timeout_ms) * std.time.ns_per_ms,
        .bypass_cache = true,
        .cache_write_mode = request.write_mode,
        .record_client_metrics = false,
    });

    const completed = switch (result) {
        .submitted => false,
        .ready => |*step| blk: {
            step.deinit();
            break :blk true;
        },
    };
    if (ctx.markSubmitReturned(completed)) ctx.destroy();
}

fn onCompletion(ctx_ptr: *anyopaque, generation: u64, completion: upstream_async.UpstreamCompletion) void {
    const ctx: *RefreshContext = @ptrCast(@alignCast(ctx_ptr));
    ctx.enterCallback();
    var completed = true;
    defer if (ctx.leaveCallback(completed)) ctx.destroy();

    const step = ctx.operation.resumeUpstream(generation, completion);
    const result = ctx.operation.submitStep(step) catch |err| {
        logger.warnWithId(SCOPE, &ctx.request_id, "缓存刷新 continuation 提交失败: error={s}", .{@errorName(err)});
        return;
    };
    switch (result) {
        .submitted => {
            completed = false;
        },
        .ready => |ready_value| {
            var ready = ready_value;
            ready.deinit();
        },
    }
}

fn publishCancel(ctx_ptr: *anyopaque, cancel_data: upstream_async.CancelData) bool {
    const ctx: *RefreshContext = @ptrCast(@alignCast(ctx_ptr));
    const token = ctx.active_token orelse return true;
    return ctx.dispatcher.refresh_queue.publishActiveOperation(token, cancel_data);
}
