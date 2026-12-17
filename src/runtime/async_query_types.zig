// runtime/async_query_types.zig - shared query cancellation/result types

const std = @import("std");
const response_body_mod = @import("response_body.zig");

const ResponseBody = response_body_mod.ResponseBody;

pub const ResultKind = enum {
    ok,
    drop,
    failed,
};

pub const AsyncQueryResult = struct {
    kind: ResultKind,
    request_id: [8]u8,
    // 借用请求缓冲，须在内联回调返回或 owner 释放查询前消费。
    input_query: []const u8 = &[_]u8{},
    response_body: ResponseBody = .empty,
    err: ?anyerror = null,

    pub fn deinit(self: *AsyncQueryResult) void {
        self.response_body.deinit();
    }

    pub fn moveBody(self: *AsyncQueryResult) ResponseBody {
        return ResponseBody.moveFrom(&self.response_body);
    }
};

pub const ResultCallback = *const fn (ctx: *anyopaque, result: AsyncQueryResult) void;

pub const CancelFlag = struct {
    canceled: std.atomic.Value(bool),
    refs: std.atomic.Value(usize),
    allocator: ?std.mem.Allocator = null,
    cancel_mutex: std.Io.Mutex = .init,
    cancel_ctx: ?*anyopaque = null,
    cancel_fn: ?*const fn (*anyopaque) void = null,
    cancel_retain_fn: ?*const fn (*anyopaque) void = null,
    cancel_release_fn: ?*const fn (*anyopaque) void = null,

    pub fn init(initial: bool) CancelFlag {
        return .{
            .canceled = std.atomic.Value(bool).init(initial),
            .refs = std.atomic.Value(usize).init(1),
        };
    }

    pub fn create(allocator: std.mem.Allocator, initial: bool) !*CancelFlag {
        const flag = try allocator.create(CancelFlag);
        flag.* = CancelFlag.init(initial);
        flag.allocator = allocator;
        return flag;
    }

    pub fn retain(self: *CancelFlag) *CancelFlag {
        _ = self.refs.fetchAdd(1, .acq_rel);
        return self;
    }

    pub fn release(self: *CancelFlag) void {
        const prev = self.refs.fetchSub(1, .acq_rel);
        if (prev == 1) {
            if (self.allocator) |allocator| allocator.destroy(self);
        }
    }

    pub fn load(self: *const CancelFlag, comptime order: std.lang.AtomicOrder) bool {
        return self.canceled.load(order);
    }

    /// 统一的可取消性检查，`flag` 为 null 时视为未取消。
    pub fn isCanceled(flag: ?*CancelFlag) bool {
        const f = flag orelse return false;
        return f.load(.acquire);
    }

    pub fn cancel(self: *CancelFlag) void {
        var cancel_ctx: ?*anyopaque = null;
        var cancel_fn: ?*const fn (*anyopaque) void = null;
        var cancel_release_fn: ?*const fn (*anyopaque) void = null;

        self.cancel_mutex.lockUncancelable(std.Options.debug_io);
        if (self.canceled.load(.acquire)) {
            self.cancel_mutex.unlock(std.Options.debug_io);
            return;
        }
        self.canceled.store(true, .release);
        cancel_ctx = self.cancel_ctx;
        cancel_fn = self.cancel_fn;
        cancel_release_fn = self.cancel_release_fn;
        if (cancel_ctx) |ctx| self.cancel_retain_fn.?(ctx);
        self.cancel_mutex.unlock(std.Options.debug_io);

        if (cancel_ctx) |ctx| {
            defer cancel_release_fn.?(ctx);
            if (cancel_fn) |func| func(ctx);
        }
    }

    /// Retain/release keep `ctx` alive while a cancel callback runs outside the mutex.
    pub fn attachCancel(
        self: *CancelFlag,
        ctx: *anyopaque,
        func: *const fn (*anyopaque) void,
        retain_fn: *const fn (*anyopaque) void,
        release_fn: *const fn (*anyopaque) void,
    ) void {
        var call_now = false;
        self.cancel_mutex.lockUncancelable(std.Options.debug_io);
        self.cancel_ctx = ctx;
        self.cancel_fn = func;
        self.cancel_retain_fn = retain_fn;
        self.cancel_release_fn = release_fn;
        call_now = self.canceled.load(.acquire);
        if (call_now) retain_fn(ctx);
        self.cancel_mutex.unlock(std.Options.debug_io);

        if (call_now) {
            defer release_fn(ctx);
            func(ctx);
        }
    }

    pub fn detachCancel(self: *CancelFlag, ctx: *anyopaque) void {
        self.cancel_mutex.lockUncancelable(std.Options.debug_io);
        if (self.cancel_ctx == ctx) {
            self.cancel_ctx = null;
            self.cancel_fn = null;
            self.cancel_retain_fn = null;
            self.cancel_release_fn = null;
        }
        self.cancel_mutex.unlock(std.Options.debug_io);
    }
};
