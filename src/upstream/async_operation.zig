// upstream/async_operation.zig - logical upstream async query contract

const std = @import("std");
const response_body_mod = @import("../runtime/response_body.zig");

pub const ResponseBody = response_body_mod.ResponseBody;

pub const UpstreamCompletion = union(enum) {
    ok: struct {
        body: ResponseBody,
        effective_rcode: u16,
        layout: ?@import("../wire/dns/response_validation.zig").Layout = null,
    },
    failed: anyerror,
    rejected: anyerror,
    canceled,

    pub fn deinit(self: *UpstreamCompletion) void {
        switch (self.*) {
            .ok => |*ok| ok.body.deinit(),
            .failed, .rejected, .canceled => {},
        }
        self.* = .canceled;
    }
};

pub const CompletionFn = *const fn (*anyopaque, u64, UpstreamCompletion) void;
pub const OperationSink = struct {
    ctx: *anyopaque,
    /// Publishes cancellation state before completion can run; true asks the
    /// submitter to cancel after leaving its publication lock.
    publish: *const fn (*anyopaque, AsyncOperation) bool,
};

pub const AsyncSubmitRequest = struct {
    /// Borrowed during submit only; owners retaining it must copy.
    name: []const u8,
    qtype: u16,
    /// Borrowed during submit only; completion owns its returned response body.
    query_packet: []const u8,
    request_id: [8]u8,
    deadline_ns: ?u64 = null,
    generation: u64,
    completion_ctx: *anyopaque,
    completion_fn: CompletionFn,
    operation_sink: ?OperationSink = null,

    pub fn publishOperation(self: AsyncSubmitRequest, operation: AsyncOperation) bool {
        const sink = self.operation_sink orelse return false;
        return sink.publish(sink.ctx, operation);
    }
};

pub const CancelData = struct {
    const CANCEL_STORAGE_SIZE: usize = 64;
    const CANCEL_STORAGE_ALIGN: comptime_int = @max(@alignOf(usize), @alignOf(u64));

    cancel_fn: ?*const fn (*CancelData) void = null,
    cancel_storage: [CANCEL_STORAGE_SIZE]u8 align(CANCEL_STORAGE_ALIGN) = undefined,

    pub fn init(comptime T: type, data: T, comptime cancel_fn: *const fn (*T) void) CancelData {
        comptime {
            if (@sizeOf(T) > CANCEL_STORAGE_SIZE) @compileError("AsyncOperation cancel data is too large");
            if (@alignOf(T) > CANCEL_STORAGE_ALIGN) @compileError("AsyncOperation cancel data alignment is too large");
        }
        var data_out = CancelData{ .cancel_fn = cancelThunk(T, cancel_fn) };
        std.mem.bytesAsValue(T, data_out.cancel_storage[0..@sizeOf(T)]).* = data;
        return data_out;
    }

    pub fn cancel(self: *CancelData) void {
        if (self.cancel_fn) |cancel_fn| cancel_fn(self);
    }

    fn cancelThunk(comptime T: type, comptime cancel_fn: *const fn (*T) void) *const fn (*CancelData) void {
        return struct {
            fn call(data: *CancelData) void {
                cancel_fn(std.mem.bytesAsValue(T, data.cancel_storage[0..@sizeOf(T)]));
            }
        }.call;
    }
};

pub const AsyncOperation = struct {
    cancel_data: CancelData = .{},
    canceled: std.atomic.Value(bool) = std.atomic.Value(bool).init(false),

    pub fn init(comptime T: type, data: T, comptime cancel_fn: *const fn (*T) void) AsyncOperation {
        return .{ .cancel_data = CancelData.init(T, data, cancel_fn) };
    }

    pub fn noop() AsyncOperation {
        return .{};
    }

    pub fn cancel(self: *AsyncOperation) void {
        if (self.canceled.swap(true, .acq_rel)) return;
        self.cancel_data.cancel();
    }

    pub fn cancelDataCopy(self: *const AsyncOperation) CancelData {
        return self.cancel_data;
    }
};
