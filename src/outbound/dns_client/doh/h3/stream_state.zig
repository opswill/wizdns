// DoH3 client stream pool, ready queue and writable/deadline state helpers.

const std = @import("std");
const packet = @import("../../../../wire/dns/mod.zig");

pub fn Handler(comptime Ctx: type) type {
    return struct {
        pub fn discardOutstanding(client: anytype) void {
            client.schedule.clear();
            while (client.pending_streams.pop()) |ctx| destroyLeased(client, ctx);
            while (client.active_streams.pop()) |ctx| {
                client.objects.unbindObject(client, ctx.stream_id);
                ctx.active = false;
                if (!ctx.reaped or ctx.response_consumed) destroyLeased(client, ctx);
            }
            while (client.ready_streams.pop()) |ctx| destroyLeased(client, ctx);
            std.debug.assert(client.leased_streams == 0);
        }

        fn destroyLeased(client: anytype, ctx: *Ctx.StreamContext) void {
            std.debug.assert(client.leased_streams != 0);
            client.leased_streams -= 1;
            client.objects.discard(.doh3, ctx);
        }

        pub fn acquire(client: anytype) !*Ctx.StreamContext {
            const ctx = try client.objects.acquire(.doh3);
            client.leased_streams += 1;
            return ctx;
        }

        pub fn release(client: anytype, ctx: *Ctx.StreamContext) void {
            std.debug.assert(client.leased_streams != 0);
            client.leased_streams -= 1;
            client.objects.release(.doh3, ctx);
        }

        fn consumeResult(client: anytype, handle: *Ctx.StreamContext) void {
            if (handle.active) {
                handle.response_consumed = true;
                handle.response_data.clearRetainingCapacity();
            } else release(client, handle);
        }

        pub fn pollResult(client: anytype, handle: *Ctx.StreamContext, allocator: std.mem.Allocator) !Ctx.AsyncPollResult {
            const done = handle.reaped and (handle.response_complete or handle.failed != null);
            if (!done) handle.failed = error.InvalidReadyState;

            if (handle.failed) |err| {
                consumeResult(client, handle);
                return .{ .failed = err };
            }
            if (handle.http_status != 200) {
                consumeResult(client, handle);
                return .{ .failed = error.HttpError };
            }

            const original_dns_id = handle.original_dns_id;
            const response = try allocator.dupe(u8, handle.response_data.items);
            consumeResult(client, handle);
            if (response.len < 2) {
                allocator.free(response);
                return .{ .failed = error.EmptyResponse };
            }
            packet.transaction_id.writeAssumeCapacity(response, original_dns_id);
            return .{ .ready = response };
        }

        pub fn takeReadyResult(client: anytype, allocator: std.mem.Allocator) !?Ctx.ReadyResult {
            const handle = client.ready_streams.pop() orelse return null;
            errdefer client.ready_streams.push(handle);
            const token = handle.token;
            const result = try pollResult(client, handle, allocator);
            return .{ .token = token, .result = result };
        }

        pub fn markReady(client: anytype, ctx: *Ctx.StreamContext) void {
            if (ctx.reaped) return;
            client.ready_streams.push(ctx);
            ctx.reaped = true;
        }

        pub fn failAll(client: anytype, err: anyerror) void {
            client.schedule.clear();

            while (client.pending_streams.pop()) |ctx| {
                if (ctx.failed == null and !ctx.response_complete) ctx.failed = err;
                markReady(client, ctx);
            }

            while (client.active_streams.pop()) |ctx| {
                client.objects.unbindObject(client, ctx.stream_id);
                ctx.active = false;
                ctx.stream_closed = true;
                if (!ctx.reaped and ctx.failed == null and !ctx.response_complete) ctx.failed = err;
                if (!ctx.response_consumed) markReady(client, ctx);
                clearWritePending(client, ctx);
                if (ctx.response_consumed) release(client, ctx);
            }
        }

        pub fn findActiveById(client: anytype, stream_id: i64) ?*Ctx.StreamContext {
            return client.objects.getObject(.doh3, client, stream_id);
        }

        pub fn markWritePending(client: anytype, ctx: *Ctx.StreamContext) void {
            if (ctx.write_pending) return;
            ctx.write_pending = true;
            client.active_writable_streams += 1;
        }

        pub fn clearWritePending(client: anytype, ctx: *Ctx.StreamContext) void {
            if (!ctx.write_pending) return;
            ctx.write_pending = false;
            if (client.active_writable_streams != 0) {
                client.active_writable_streams -= 1;
            }
        }
    };
}
