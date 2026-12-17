// Test-only synchronous adapter over production Upstream/ProtocolResolver async submission.
const std = @import("std");
const wizdns = @import("wizdns");
const upstream_async = wizdns.upstream.async_operation;
const OwnedQueryResponse = wizdns.upstream.OwnedQueryResponse;
const CancelFlag = wizdns.runtime.async_query_types.CancelFlag;

const WaitState = struct {
    io: std.Io,
    done: std.Io.Event = .unset,
    completion: upstream_async.UpstreamCompletion = .canceled,

    fn complete(ctx: *anyopaque, _: u64, completion: upstream_async.UpstreamCompletion) void {
        const self: *WaitState = @ptrCast(@alignCast(ctx));
        self.completion = completion;
        self.done.set(self.io);
    }
};

fn formatRequestId(request_id: []const u8) [8]u8 {
    var out: [8]u8 = @splat(' ');
    const n = @min(out.len, request_id.len);
    @memcpy(out[0..n], request_id[0..n]);
    return out;
}

pub fn prepare(target: anytype) anyerror!void {
    const T = @TypeOf(target);
    if (T == *wizdns.upstream.ProtocolResolver) {
        try target.ensureRuntime();
    } else if (T == *wizdns.upstream.Server) {
        try target.resolver.ensureRuntime();
    } else if (T == *wizdns.upstream.Group) {
        for (target.members) |member| try prepare(member);
    } else if (T == *wizdns.upstream.Upstream or T == *const wizdns.upstream.Upstream) {
        try prepare(target.*);
    } else {
        switch (target) {
            .server => |server| try prepare(server),
            .group => |group| try prepare(group),
        }
    }
}

/// Runs an `Upstream`, `*Group`, `*Server`, or `*ProtocolResolver` async submit synchronously for tests.
pub fn queryBlocking(
    target: anytype,
    name: []const u8,
    qtype: u16,
    query_packet: []const u8,
    request_id: []const u8,
    cancel_flag: ?*CancelFlag,
) !OwnedQueryResponse {
    if (CancelFlag.isCanceled(cancel_flag)) return error.Canceled;
    try prepare(target);

    var wait = WaitState{ .io = std.testing.io };
    const req = upstream_async.AsyncSubmitRequest{
        .name = name,
        .qtype = qtype,
        .query_packet = query_packet,
        .request_id = formatRequestId(request_id),
        .generation = 1,
        .completion_ctx = &wait,
        .completion_fn = WaitState.complete,
    };

    const TargetType = @TypeOf(target);
    var op = if (TargetType == *wizdns.upstream.ProtocolResolver)
        try target.submitRuntimeAsync(req)
    else
        try target.submitAsync(req);

    if (cancel_flag) |flag| {
        while (!wait.done.isSet()) {
            if (flag.isCanceled()) {
                op.cancel();
                break;
            }
            wizdns.platform.compat.time.sleepNs(std.time.ns_per_ms);
        }
    }
    wait.done.waitUncancelable(wait.io);

    switch (wait.completion) {
        .ok => |*ok| return .{
            .body = upstream_async.ResponseBody.moveFrom(&ok.body),
            .effective_rcode = ok.effective_rcode,
        },
        .failed, .rejected => |err| return err,
        .canceled => return error.Canceled,
    }
}
