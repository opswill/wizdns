// Upstream group selection, async query lifetimes, and metrics.
const std = @import("std");
const compat_atomic = @import("../platform/mod.zig").compat.atomic;
const async_operation = @import("async_operation.zig");
const Upstream = @import("mod.zig").Upstream;
const group_async = @import("group_async.zig");
const strategy = @import("strategy.zig");
const metrics_lib = @import("../observability/metrics.zig");
const logger = @import("../observability/logger.zig");
const platform = @import("../platform/mod.zig");
const LifetimeGate = @import("../runtime/lifetime_gate.zig").LifetimeGate;

const SCOPE = "upstream.group";
const compat_time = platform.compat.time;
const compat_random = platform.compat.random;
const ACTIVE_DRAIN_WARN_NS: u64 = 200 * std.time.ns_per_ms;

fn allocMemberSelectedCounts(allocator: std.mem.Allocator, member_count: usize) ![]compat_atomic.Value(u64) {
    const counts = try allocator.alloc(compat_atomic.Value(u64), member_count);
    for (counts) |*counter| {
        counter.* = compat_atomic.Value(u64).init(0);
    }
    return counts;
}

pub const Group = struct {
    name: []const u8,
    io: std.Io,
    allocator: std.mem.Allocator,
    members: []const Upstream,
    member_selected_counts: []compat_atomic.Value(u64),
    strategy: strategy.Strategy,
    strategy_ctx: strategy.Context,
    requests_total: compat_atomic.Value(u64),
    race_submitted_total: compat_atomic.Value(u64),
    race_canceled_total: compat_atomic.Value(u64),
    race_winner_total: compat_atomic.Value(u64),
    race_winner_index_sum: compat_atomic.Value(u64),
    race_member_count_sum: compat_atomic.Value(u64),
    race_last_parallelism: std.atomic.Value(usize),
    lifetime: LifetimeGate = .{},
    async_mutex: std.Io.Mutex = .init,
    next_async_id: compat_atomic.Value(u64) = compat_atomic.Value(u64).init(1),
    failover_async_ops: std.AutoHashMapUnmanaged(u64, *group_async.FailoverAsyncContext(Group)) = .empty,
    race_async_ops: std.AutoHashMapUnmanaged(u64, *group_async.RaceAsyncContext(Group)) = .empty,

    /// Copies the member list; name and server objects must outlive the group.
    /// Requires at least two server members and rejects nested groups.
    pub fn init(
        io: std.Io,
        name: []const u8,
        allocator: std.mem.Allocator,
        members: []const Upstream,
        strat: strategy.Strategy,
    ) !Group {
        if (members.len < 2) return error.InvalidGroupMembers;
        for (members) |member| {
            if (member == .group) return error.NestedGroupUnsupported;
        }

        const members_copy = try allocator.dupe(Upstream, members);
        errdefer allocator.free(members_copy);

        const member_selected_counts = try allocMemberSelectedCounts(allocator, members.len);
        errdefer allocator.free(member_selected_counts);

        const ctx: strategy.Context = switch (strat) {
            .failover => .{ .failover = {} },
            .round_robin => .{ .round_robin = .{} },
            .race => .{ .race = .{} },
            .random => .{ .random = {} },
            .qname_hash => .{ .qname_hash = {} },
            .adaptive_score => .{ .adaptive_score = try strategy.AdaptiveScoreContext.init(allocator, members.len) },
            .least_inflight => .{ .least_inflight = try strategy.LeastInflightContext.init(allocator, members.len) },
        };

        return .{
            .name = name,
            .io = io,
            .allocator = allocator,
            .members = members_copy,
            .member_selected_counts = member_selected_counts,
            .strategy = strat,
            .strategy_ctx = ctx,
            .requests_total = compat_atomic.Value(u64).init(0),
            .race_submitted_total = compat_atomic.Value(u64).init(0),
            .race_canceled_total = compat_atomic.Value(u64).init(0),
            .race_winner_total = compat_atomic.Value(u64).init(0),
            .race_winner_index_sum = compat_atomic.Value(u64).init(0),
            .race_member_count_sum = compat_atomic.Value(u64).init(0),
            .race_last_parallelism = std.atomic.Value(usize).init(0),
        };
    }

    pub fn finishActiveQuery(self: *Group) void {
        self.lifetime.release();
    }

    pub fn deinit(self: *Group) void {
        const started_ns = compat_time.monotonicNs();
        _ = self.lifetime.close();
        self.lifetime.waitDrained();
        const waited_ns = compat_time.monotonicNs() -| started_ns;
        if (waited_ns >= ACTIVE_DRAIN_WARN_NS) {
            logger.warn(SCOPE, "Group drain waited longer than expected: group={s} waited_ms={d}", .{
                self.name,
                waited_ns / std.time.ns_per_ms,
            });
        }

        switch (self.strategy) {
            .adaptive_score => self.strategy_ctx.adaptive_score.deinit(),
            .least_inflight => self.strategy_ctx.least_inflight.deinit(),
            else => {},
        }

        self.allocator.free(self.members);
        self.members = &.{};
        if (self.member_selected_counts.len != 0) {
            self.allocator.free(self.member_selected_counts);
            self.member_selected_counts = &.{};
        }
        self.async_mutex.lockUncancelable(self.io);
        self.failover_async_ops.deinit(self.allocator);
        self.race_async_ops.deinit(self.allocator);
        self.async_mutex.unlock(self.io);
    }

    pub fn noteMemberSelected(self: *Group, member_index: usize) void {
        if (member_index >= self.member_selected_counts.len) return;
        _ = self.member_selected_counts[member_index].fetchAdd(1, .monotonic);
    }

    pub fn snapshotMetrics(self: *Group, allocator: std.mem.Allocator) !metrics_lib.UpstreamGroupSnapshot {
        const members = try allocator.alloc(metrics_lib.UpstreamGroupMemberSnapshot, self.members.len);
        for (self.members, 0..) |member, idx| {
            members[idx] = .{
                .name = member.getName(),
                .selected_total = if (idx < self.member_selected_counts.len) self.member_selected_counts[idx].load(.monotonic) else 0,
            };
        }

        return .{
            .name = self.name,
            .strategy = @tagName(self.strategy),
            .requests_total = self.requests_total.load(.monotonic),
            .members = members,
            .race_submitted_total = self.race_submitted_total.load(.monotonic),
            .race_canceled_total = self.race_canceled_total.load(.monotonic),
            .race_winner_total = self.race_winner_total.load(.monotonic),
            .race_winner_index_sum = self.race_winner_index_sum.load(.monotonic),
            .race_member_count_sum = self.race_member_count_sum.load(.monotonic),
            .race_last_parallelism = self.race_last_parallelism.load(.monotonic),
        };
    }

    const SelectionOutcome = enum {
        ok,
        failed,
        canceled,
    };

    const SingleMemberAsyncContext = struct {
        group: *Group,
        completion_ctx: *anyopaque,
        completion_fn: async_operation.CompletionFn,
        selection: AsyncSelection,

        fn complete(ctx: *anyopaque, generation: u64, completion: async_operation.UpstreamCompletion) void {
            const self: *SingleMemberAsyncContext = @ptrCast(@alignCast(ctx));
            const group = self.group;
            const completion_ctx = self.completion_ctx;
            const completion_fn = self.completion_fn;
            const outcome: SelectionOutcome = switch (completion) {
                .ok => .ok,
                .failed => .failed,
                .canceled, .rejected => .canceled,
            };
            // Update strategy accounting before invoking downstream continuations.
            self.selection.finish(outcome);
            group.allocator.destroy(self);
            defer group.finishActiveQuery();

            completion_fn(completion_ctx, generation, completion);
        }
    };

    const AsyncSelection = struct {
        index: usize,
        least_counter: ?*std.atomic.Value(u32) = null,
        adaptive_stat: ?*strategy.UpstreamStats = null,
        started_ns: u64 = 0,

        fn finish(self: *AsyncSelection, outcome: SelectionOutcome) void {
            if (self.least_counter) |counter| {
                _ = counter.fetchSub(1, .acq_rel);
                self.least_counter = null;
            }
            if (self.adaptive_stat) |stat| {
                if (outcome != .canceled) {
                    const duration_ns = compat_time.monotonicNs() -| self.started_ns;
                    stat.record(duration_ns, outcome == .ok);
                }
                self.adaptive_stat = null;
            }
        }
    };

    fn selectAsyncMember(self: *Group, req: async_operation.AsyncSubmitRequest, members: []const Upstream) !AsyncSelection {
        if (members.len == 0) return error.NoUpstreams;

        const idx: usize = switch (self.strategy) {
            .round_robin => self.strategy_ctx.round_robin.current.fetchAdd(1, .monotonic) % members.len,
            .random => compat_random.uintLessThan(usize, members.len),
            .qname_hash => @intCast(strategy.hashDomain(req.name) % members.len),
            .failover, .race => 0,
            .least_inflight => blk: {
                const lr_ctx = &self.strategy_ctx.least_inflight;
                if (lr_ctx.active_requests.len != members.len) return error.InvalidContext;
                var best_idx: usize = 0;
                var best_count = lr_ctx.active_requests[0].value.load(.acquire);
                for (lr_ctx.active_requests[1..], 1..) |*counter, i| {
                    const count = counter.value.load(.acquire);
                    if (count < best_count) {
                        best_count = count;
                        best_idx = i;
                    }
                }
                break :blk best_idx;
            },
            .adaptive_score => blk: {
                const dynamic_ctx = &self.strategy_ctx.adaptive_score;
                if (dynamic_ctx.stats.len != members.len) return error.InvalidContext;
                var best_idx: usize = 0;
                var best_score = dynamic_ctx.stats[0].getScore();
                for (dynamic_ctx.stats[1..], 1..) |*stat, i| {
                    const score = stat.getScore();
                    if (score < best_score) {
                        best_score = score;
                        best_idx = i;
                    }
                }
                break :blk best_idx;
            },
        };

        self.noteMemberSelected(idx);
        return switch (self.strategy) {
            .least_inflight => blk: {
                const counter = &self.strategy_ctx.least_inflight.active_requests[idx].value;
                _ = counter.fetchAdd(1, .acq_rel);
                break :blk .{ .index = idx, .least_counter = counter };
            },
            .adaptive_score => .{
                .index = idx,
                .adaptive_stat = &self.strategy_ctx.adaptive_score.stats[idx],
                .started_ns = compat_time.monotonicNs(),
            },
            else => .{ .index = idx },
        };
    }

    pub fn submitAsync(self: *Group, req: async_operation.AsyncSubmitRequest) !async_operation.AsyncOperation {
        if (!(self.lifetime.acquire() catch return error.Stopping)) return error.Stopping;
        errdefer self.finishActiveQuery();

        const members = self.members;
        const strategy_name = @tagName(self.strategy);

        _ = self.requests_total.fetchAdd(1, .monotonic);
        if (self.strategy == .failover and members.len > 1) {
            return group_async.submitFailoverAsync(Group, self, req, members);
        }
        if (self.strategy == .race and members.len > 1) {
            return group_async.submitRaceAsync(Group, self, req, members);
        }

        var selection = self.selectAsyncMember(req, members) catch |err| {
            logger.warnWithId(SCOPE, &req.request_id, "Group async strategy submit failed: group={s} strategy={s} members={d} error={s}", .{ self.name, strategy_name, members.len, @errorName(err) });
            return err;
        };

        const server = switch (members[selection.index]) {
            .server => |server| server,
            .group => {
                selection.finish(.canceled);
                return error.NestedGroupUnsupported;
            },
        };

        const ctx = self.allocator.create(SingleMemberAsyncContext) catch |err| {
            selection.finish(.canceled);
            return err;
        };
        var ctx_registered = false;
        errdefer if (!ctx_registered) self.allocator.destroy(ctx);

        var child_req = req;
        child_req.completion_ctx = ctx;
        child_req.completion_fn = SingleMemberAsyncContext.complete;

        ctx.* = .{
            .group = self,
            .completion_ctx = req.completion_ctx,
            .completion_fn = req.completion_fn,
            .selection = selection,
        };
        const child = server.submitAsync(child_req) catch |err| {
            selection.finish(.canceled);
            return err;
        };
        ctx_registered = true;

        return child;
    }
};
