// Test-only synchronous adapter over production Upstream/ProtocolResolver async submission.
const std = @import("std");
const wizdns = @import("wizdns");
const upstream_async = wizdns.upstream.async_operation;
const OwnedQueryResponse = wizdns.upstream.OwnedQueryResponse;

pub const WaitState = struct {
    io: std.Io,
    done: std.Io.Event = .unset,
    generation: u64 = 0,
    completion: upstream_async.UpstreamCompletion = .canceled,

    pub fn complete(ctx: *anyopaque, generation: u64, completion: upstream_async.UpstreamCompletion) void {
        const self: *WaitState = @ptrCast(@alignCast(ctx));
        self.generation = generation;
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
) !OwnedQueryResponse {
    try prepare(target);

    var wait = WaitState{ .io = std.testing.io };
    const req = upstream_async.AsyncSubmitRequest{
        .name = name,
        .qtype = qtype,
        .query_packet = query_packet,
        .request_id = formatRequestId(request_id),
        .generation = 0x1_0000_0001,
        .completion_ctx = &wait,
        .completion_fn = WaitState.complete,
    };

    const TargetType = @TypeOf(target);
    _ = if (TargetType == *wizdns.upstream.ProtocolResolver)
        try target.submitRuntimeAsync(req)
    else
        try target.submitAsync(req);

    wait.done.waitUncancelable(wait.io);

    defer wait.completion.deinit();
    try std.testing.expectEqual(req.generation, wait.generation);
    switch (wait.completion) {
        .ok => |*ok| return .{
            .body = upstream_async.ResponseBody.moveFrom(&ok.body),
            .effective_rcode = ok.effective_rcode,
        },
        .failed, .rejected => |err| return err,
        .canceled => return error.Canceled,
    }
}
