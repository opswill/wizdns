// DoH/2 stream pool, ready queue and deadline state helpers.

const std = @import("std");
const logger = @import("../../../../observability/logger.zig");
const packet = @import("../../../../wire/dns/mod.zig");

const SCOPE = "outbound.dns_client.doh2";

pub fn Handler(comptime Ctx: type) type {
    return struct {
        pub fn discardOutstanding(client: anytype) void {
            client.schedule.clear();
            while (client.pending_streams.pop()) |ctx| destroyLeased(client, ctx);
            while (client.active_streams.pop()) |ctx| {
                client.objects.unbindObject(client, ctx.stream_id);
                ctx.active = false;
                destroyLeased(client, ctx);
            }
            while (client.ready_streams.pop()) |ctx| {
                destroyLeased(client, ctx);
            }
        }

        pub fn deinitStreams(client: anytype) void {
            std.debug.assert(client.leased_streams == 0);
            client.schedule.clear();
        }

        pub fn markReady(client: anytype, ctx: *Ctx.StreamContext) void {
            if (ctx.reaped) return;
            client.ready_streams.push(ctx);
            ctx.reaped = true;
        }

        fn destroyLeased(client: anytype, ctx: *Ctx.StreamContext) void {
            std.debug.assert(client.leased_streams != 0);
            client.leased_streams -= 1;
            client.objects.discard(.doh2, ctx);
        }

        pub fn acquire(client: anytype) !*Ctx.StreamContext {
            const ctx = try client.objects.acquire(.doh2);
            client.leased_streams += 1;
            return ctx;
        }

        pub fn release(client: anytype, ctx: *Ctx.StreamContext) void {
            std.debug.assert(client.leased_streams != 0);
            client.leased_streams -= 1;
            client.objects.release(.doh2, ctx);
        }

        pub fn takeReadyResult(client: anytype, allocator: std.mem.Allocator) !?Ctx.ReadyResult {
            const handle = client.ready_streams.pop() orelse return null;
            errdefer client.ready_streams.push(handle);
            const token = handle.token;
            const result = try pollResult(client, handle, allocator);
            return .{ .token = token, .result = result };
        }

        pub fn pollResult(client: anytype, handle: *Ctx.StreamContext, allocator: std.mem.Allocator) !Ctx.AsyncPollResult {
            const done = handle.reaped and (handle.response_complete or handle.failed != null);
            if (!done) handle.failed = error.InvalidReadyState;

            if (handle.failed) |err| {
                release(client, handle);
                return .{ .failed = err };
            }
            if (handle.http_status != 200) {
                logger.warn(SCOPE, "DoH HTTP 错误响应: upstream={s} status={d}", .{ client.config.address, handle.http_status });
                release(client, handle);
                return .{ .failed = error.HttpError };
            }

            const original_dns_id = handle.original_dns_id;
            const response = try allocator.dupe(u8, handle.response_data.items);
            release(client, handle);

            if (response.len < 2) {
                allocator.free(response);
                return .{ .failed = error.EmptyResponse };
            }
            packet.transaction_id.writeAssumeCapacity(response, original_dns_id);
            return .{ .ready = response };
        }

        pub fn failAll(client: anytype, err: anyerror) void {
            client.schedule.clear();
            logger.warn(SCOPE, "DoH 连接错误，所有流已取消: upstream={s}:{d} error={s}", .{ client.config.address, client.config.port, @errorName(err) });

            while (client.pending_streams.pop()) |ctx| {
                if (ctx.failed == null and !ctx.response_complete) ctx.failed = err;
                markReady(client, ctx);
            }

            while (client.active_streams.pop()) |ctx| {
                client.objects.unbindObject(client, ctx.stream_id);
                ctx.active = false;
                if (ctx.failed == null and !ctx.response_complete) ctx.failed = err;
                markReady(client, ctx);
            }
        }

        pub fn reapFinished(client: anytype) void {
            while (client.schedule.pop()) |ctx| {
                if (!ctx.active) continue;
                if (!ctx.response_complete and ctx.failed == null) continue;
                markReady(client, ctx);
                client.objects.unbindObject(client, ctx.stream_id);
                client.schedule.remove(ctx);
                client.active_streams.remove(ctx);
                ctx.active = false;
            }
        }
    };
}
