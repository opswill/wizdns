// Async failover and race operation lifetimes for upstream groups.

const std = @import("std");
const async_operation = @import("async_operation.zig");
const Upstream = @import("mod.zig").Upstream;
const compat_time = @import("../platform/mod.zig").compat.time;

fn deadlineExpired(deadline_ns: ?u64) bool {
    return if (deadline_ns) |deadline| compat_time.monotonicNs() >= deadline else false;
}

fn isTerminalControlError(err: anyerror) bool {
    return err == error.Canceled or err == error.Interrupted or err == error.Stopping;
}

fn exhaustedCompletion(err: anyerror) async_operation.UpstreamCompletion {
    if (isTerminalControlError(err)) return .canceled;
    return .{ .failed = if (err == error.Timeout) err else error.AllUpstreamsFailed };
}

fn allocNameAndPacket(allocator: std.mem.Allocator, name: []const u8, query_packet: []const u8) ![]u8 {
    const buf = try allocator.alloc(u8, name.len + query_packet.len);
    @memcpy(buf[0..name.len], name);
    @memcpy(buf[name.len..], query_packet);
    return buf;
}

pub fn FailoverAsyncContext(comptime GroupType: type) type {
    return struct {
        group: *GroupType,
        op_id: u64,
        members: []const Upstream,
        payload: []u8,
        name_len: usize,
        request_id: [8]u8,
        qtype: u16,
        deadline_ns: ?u64,
        generation: u64,
        completion_ctx: *anyopaque,
        completion_fn: async_operation.CompletionFn,
        mutex: std.Io.Mutex = .init,
        ref_count: std.atomic.Value(usize) = std.atomic.Value(usize).init(1),
        next_index: usize = 0,
        child: async_operation.AsyncOperation = .noop(),
        child_active: bool = false,
        canceling: bool = false,
        published: bool = false,
        final_delivered: bool = false,
        pending_final: ?async_operation.UpstreamCompletion = null,
        finish_group_on_free: bool = true,

        const Self = @This();

        fn nameSlice(self: *const Self) []const u8 {
            return self.payload[0..self.name_len];
        }

        fn packetSlice(self: *const Self) []const u8 {
            return self.payload[self.name_len..];
        }

        fn retain(self: *Self) void {
            _ = self.ref_count.fetchAdd(1, .acq_rel);
        }

        fn release(self: *Self) void {
            if (self.ref_count.fetchSub(1, .acq_rel) != 1) return;
            const group = self.group;
            const finish_group = self.finish_group_on_free;
            group.allocator.free(self.payload);
            group.allocator.destroy(self);
            if (finish_group) group.finishActiveQuery();
        }

        fn childRequest(self: *Self) async_operation.AsyncSubmitRequest {
            return .{
                .name = self.nameSlice(),
                .qtype = self.qtype,
                .query_packet = self.packetSlice(),
                .request_id = self.request_id,
                .deadline_ns = self.deadline_ns,
                .generation = self.generation,
                .completion_ctx = self,
                .completion_fn = complete,
                .operation_sink = .{ .ctx = self, .publish = publishChild },
            };
        }

        fn publishChild(ctx: *anyopaque, operation: async_operation.AsyncOperation) bool {
            const self: *Self = @ptrCast(@alignCast(ctx));
            self.mutex.lockUncancelable(self.group.io);
            defer self.mutex.unlock(self.group.io);
            self.child = operation;
            self.child_active = true;
            return self.canceling;
        }

        fn removeFromGroup(self: *Self) void {
            self.group.async_mutex.lockUncancelable(self.group.io);
            _ = self.group.failover_async_ops.remove(self.op_id);
            self.group.async_mutex.unlock(self.group.io);
        }

        fn submitNext(self: *Self) !void {
            if (deadlineExpired(self.deadline_ns)) return error.Timeout;
            while (true) {
                if (deadlineExpired(self.deadline_ns)) return error.Timeout;
                self.mutex.lockUncancelable(self.group.io);
                if (self.canceling) {
                    self.mutex.unlock(self.group.io);
                    return error.Canceled;
                }
                if (self.next_index >= self.members.len) {
                    self.mutex.unlock(self.group.io);
                    return error.AllUpstreamsFailed;
                }
                const idx = self.next_index;
                self.next_index += 1;
                self.child = .noop();
                self.child_active = false;
                self.mutex.unlock(self.group.io);

                const server = switch (self.members[idx]) {
                    .server => |server| server,
                    .group => return error.NestedGroupUnsupported,
                };
                self.group.noteMemberSelected(idx);
                // Keep ctx alive across submit even if completion fires synchronously.
                self.retain();
                const op = server.submitAsync(self.childRequest()) catch |err| {
                    self.release();
                    if (isTerminalControlError(err)) return err;
                    continue;
                };
                self.mutex.lockUncancelable(self.group.io);
                if (!self.child_active and !self.final_delivered) {
                    self.child = op;
                    self.child_active = true;
                }
                const should_cancel = self.canceling and self.child_active;
                const cancel_data = if (should_cancel) self.child.cancelDataCopy() else null;
                self.mutex.unlock(self.group.io);
                if (cancel_data) |cd| {
                    var copy = cd;
                    copy.cancel();
                }
                self.release();
                return;
            }
        }

        fn complete(ctx: *anyopaque, generation: u64, completion_in: async_operation.UpstreamCompletion) void {
            const self: *Self = @ptrCast(@alignCast(ctx));
            self.retain();
            defer self.release();

            var completion = switch (completion_in) {
                .failed, .rejected => |err| if (isTerminalControlError(err)) async_operation.UpstreamCompletion.canceled else completion_in,
                else => completion_in,
            };
            var final_completion: ?async_operation.UpstreamCompletion = null;
            var try_next = false;

            self.mutex.lockUncancelable(self.group.io);
            self.child_active = false;
            if (self.final_delivered) {
                completion.deinit();
                self.mutex.unlock(self.group.io);
                return;
            }
            if (self.canceling) {
                completion.deinit();
                self.final_delivered = true;
                if (self.published) {
                    final_completion = .canceled;
                } else {
                    self.pending_final = .canceled;
                }
            } else switch (completion) {
                .ok => {
                    self.final_delivered = true;
                    if (self.published) {
                        final_completion = completion;
                    } else {
                        self.pending_final = completion;
                    }
                    completion = .canceled;
                },
                .canceled => {
                    self.final_delivered = true;
                    if (self.published) {
                        final_completion = .canceled;
                    } else {
                        self.pending_final = .canceled;
                    }
                },
                .failed, .rejected => {
                    completion.deinit();
                    try_next = true;
                },
            }
            self.mutex.unlock(self.group.io);

            if (try_next) {
                if (self.submitNext()) {
                    return;
                } else |err| {
                    self.mutex.lockUncancelable(self.group.io);
                    if (!self.final_delivered) {
                        self.final_delivered = true;
                        const resolved = if (self.canceling) async_operation.UpstreamCompletion.canceled else exhaustedCompletion(err);
                        if (self.published) {
                            final_completion = resolved;
                        } else {
                            self.pending_final = resolved;
                        }
                    }
                    self.mutex.unlock(self.group.io);
                }
            }

            if (final_completion) |final| {
                self.removeFromGroup();
                self.completion_fn(self.completion_ctx, generation, final);
                // Release the active operation ownership ref.
                self.release();
            }
        }
    };
}

fn FailoverCancel(comptime GroupType: type) type {
    return struct {
        group: *GroupType,
        op_id: u64,

        fn cancel(self: *@This()) void {
            var ctx_opt: ?*FailoverAsyncContext(GroupType) = null;
            self.group.async_mutex.lockUncancelable(self.group.io);
            if (self.group.failover_async_ops.fetchRemove(self.op_id)) |entry| {
                ctx_opt = entry.value;
                entry.value.retain();
            }
            self.group.async_mutex.unlock(self.group.io);

            const ctx = ctx_opt orelse return;
            defer ctx.release();

            var child_cancel: ?async_operation.CancelData = null;
            ctx.mutex.lockUncancelable(self.group.io);
            ctx.canceling = true;
            if (ctx.child_active) {
                child_cancel = ctx.child.cancelDataCopy();
            }
            ctx.mutex.unlock(self.group.io);
            if (child_cancel) |*cancel_data| cancel_data.cancel();
        }
    };
}

pub fn submitFailoverAsync(comptime GroupType: type, group: *GroupType, req: async_operation.AsyncSubmitRequest, members: []const Upstream) !async_operation.AsyncOperation {
    const Context = FailoverAsyncContext(GroupType);
    const ctx = try group.allocator.create(Context);
    var ctx_owned = true;
    errdefer if (ctx_owned) group.allocator.destroy(ctx);

    const payload = try allocNameAndPacket(group.allocator, req.name, req.query_packet);

    const op_id = group.next_async_id.fetchAdd(1, .monotonic);
    ctx.* = .{
        .group = group,
        .op_id = op_id,
        .members = members,
        .payload = payload,
        .name_len = req.name.len,
        .request_id = req.request_id,
        .qtype = req.qtype,
        .deadline_ns = req.deadline_ns,
        .generation = req.generation,
        .completion_ctx = req.completion_ctx,
        .completion_fn = req.completion_fn,
    };
    ctx_owned = false;
    // Extra ref keeps ctx alive through initial submit + publishOperation.
    ctx.retain();
    defer ctx.release();

    group.async_mutex.lockUncancelable(group.io);
    group.failover_async_ops.put(group.allocator, op_id, ctx) catch |err| {
        group.async_mutex.unlock(group.io);
        ctx.finish_group_on_free = false;
        ctx.release();
        return err;
    };
    group.async_mutex.unlock(group.io);

    ctx.submitNext() catch |err| {
        ctx.removeFromGroup();
        ctx.finish_group_on_free = false;
        ctx.release();
        return err;
    };

    const operation = async_operation.AsyncOperation.init(FailoverCancel(GroupType), .{
        .group = group,
        .op_id = op_id,
    }, FailoverCancel(GroupType).cancel);
    const cancel_after_publish = req.publishOperation(operation);
    var deferred_final: ?async_operation.UpstreamCompletion = null;
    ctx.mutex.lockUncancelable(group.io);
    ctx.published = true;
    deferred_final = ctx.pending_final;
    ctx.pending_final = null;
    ctx.mutex.unlock(group.io);
    if (deferred_final) |final| {
        ctx.removeFromGroup();
        ctx.completion_fn(ctx.completion_ctx, ctx.generation, final);
        ctx.release();
    } else if (cancel_after_publish) {
        var cancel_operation = operation;
        cancel_operation.cancel();
    }
    return operation;
}

pub fn RaceChildContext(comptime GroupType: type) type {
    return struct {
        parent: *RaceAsyncContext(GroupType),
        member_index: usize = 0,
        child: async_operation.AsyncOperation = .noop(),
        active: bool = false,
        cancel_dispatched: bool = false,
    };
}

pub fn RaceAsyncContext(comptime GroupType: type) type {
    return struct {
        group: *GroupType,
        op_id: u64,
        members: []const Upstream,
        children: []RaceChildContext(GroupType),
        payload: []u8,
        name_len: usize,
        request_id: [8]u8,
        qtype: u16,
        deadline_ns: ?u64,
        generation: u64,
        completion_ctx: *anyopaque,
        completion_fn: async_operation.CompletionFn,
        mutex: std.Io.Mutex = .init,
        ref_count: std.atomic.Value(usize) = std.atomic.Value(usize).init(1),
        start_index: usize,
        next_offset: usize = 0,
        active_count: usize = 0,
        final_sent: bool = false,
        canceling: bool = false,
        published: bool = false,
        submitting_initial: bool = true,
        pending_final: ?async_operation.UpstreamCompletion = null,
        finish_group_on_free: bool = true,

        const Self = @This();
        const Child = RaceChildContext(GroupType);

        fn nameSlice(self: *const Self) []const u8 {
            return self.payload[0..self.name_len];
        }

        fn packetSlice(self: *const Self) []const u8 {
            return self.payload[self.name_len..];
        }

        fn retain(self: *Self) void {
            _ = self.ref_count.fetchAdd(1, .acq_rel);
        }

        fn release(self: *Self) void {
            if (self.ref_count.fetchSub(1, .acq_rel) != 1) return;
            const group = self.group;
            const finish_group = self.finish_group_on_free;
            group.allocator.free(self.payload);
            group.allocator.free(self.children);
            group.allocator.destroy(self);
            if (finish_group) group.finishActiveQuery();
        }

        fn childRequest(self: *Self, child: *Child) async_operation.AsyncSubmitRequest {
            return .{
                .name = self.nameSlice(),
                .qtype = self.qtype,
                .query_packet = self.packetSlice(),
                .request_id = self.request_id,
                .deadline_ns = self.deadline_ns,
                .generation = self.generation,
                .completion_ctx = child,
                .completion_fn = complete,
                .operation_sink = .{ .ctx = child, .publish = publishChild },
            };
        }

        fn publishChild(ctx: *anyopaque, operation: async_operation.AsyncOperation) bool {
            const child: *Child = @ptrCast(@alignCast(ctx));
            const self = child.parent;
            self.mutex.lockUncancelable(self.group.io);
            defer self.mutex.unlock(self.group.io);
            child.child = operation;
            if (self.canceling or self.final_sent) {
                child.cancel_dispatched = true;
                return true;
            }
            return false;
        }

        fn removeFromGroup(self: *Self) void {
            self.group.async_mutex.lockUncancelable(self.group.io);
            _ = self.group.race_async_ops.remove(self.op_id);
            self.group.async_mutex.unlock(self.group.io);
        }

        /// Snapshots and cancels all active un-canceled children outside `self.mutex`.
        /// Returns the number of newly canceled active children.
        fn cancelAllActiveChildren(self: *Self, skip_child: ?*Child) usize {
            var total_canceled: usize = 0;
            var batch: [16]async_operation.CancelData = undefined;
            while (true) {
                var count: usize = 0;
                self.mutex.lockUncancelable(self.group.io);
                for (self.children) |*other| {
                    if (skip_child != null and other == skip_child.?) continue;
                    if (!other.active or other.cancel_dispatched) continue;
                    other.cancel_dispatched = true;
                    batch[count] = other.child.cancelDataCopy();
                    count += 1;
                    if (count == batch.len) break;
                }
                self.mutex.unlock(self.group.io);
                if (count == 0) break;
                for (batch[0..count]) |*cancel_data| {
                    cancel_data.cancel();
                }
                total_canceled += count;
            }
            if (total_canceled != 0) {
                _ = self.group.race_canceled_total.fetchAdd(total_canceled, .monotonic);
            }
            return total_canceled;
        }

        fn submitNext(self: *Self) !bool {
            if (deadlineExpired(self.deadline_ns)) return error.Timeout;
            while (true) {
                if (deadlineExpired(self.deadline_ns)) return error.Timeout;
                self.mutex.lockUncancelable(self.group.io);
                if (self.canceling or self.final_sent) {
                    self.mutex.unlock(self.group.io);
                    return false;
                }
                if (self.next_offset >= self.members.len) {
                    self.mutex.unlock(self.group.io);
                    return false;
                }
                const member_index = (self.start_index + self.next_offset) % self.members.len;
                self.next_offset += 1;
                const child = &self.children[member_index];
                child.parent = self;
                child.member_index = member_index;
                child.child = .noop();
                child.active = true;
                child.cancel_dispatched = false;
                self.active_count += 1;
                self.mutex.unlock(self.group.io);

                const server = switch (self.members[member_index]) {
                    .server => |server| server,
                    .group => {
                        self.mutex.lockUncancelable(self.group.io);
                        child.active = false;
                        self.active_count -= 1;
                        self.mutex.unlock(self.group.io);
                        return error.NestedGroupUnsupported;
                    },
                };
                self.group.noteMemberSelected(member_index);
                self.retain();
                const op = server.submitAsync(self.childRequest(child)) catch |err| {
                    self.mutex.lockUncancelable(self.group.io);
                    if (child.active) {
                        child.active = false;
                        self.active_count -= 1;
                    }
                    self.mutex.unlock(self.group.io);
                    self.release();
                    if (isTerminalControlError(err)) return err;
                    continue;
                };
                _ = self.group.race_submitted_total.fetchAdd(1, .monotonic);

                // If publishChild was not invoked by the server, record operation and check cancel state.
                var late_cancel: ?async_operation.CancelData = null;
                self.mutex.lockUncancelable(self.group.io);
                if (child.active) {
                    if (child.child.cancel_data.cancel_fn == null) {
                        child.child = op;
                    }
                    if ((self.canceling or self.final_sent) and !child.cancel_dispatched) {
                        child.cancel_dispatched = true;
                        late_cancel = child.child.cancelDataCopy();
                    }
                }
                self.mutex.unlock(self.group.io);
                if (late_cancel) |*cd| {
                    cd.cancel();
                    _ = self.group.race_canceled_total.fetchAdd(1, .monotonic);
                }
                self.release();
                return true;
            }
        }

        fn complete(ctx: *anyopaque, generation: u64, completion_in: async_operation.UpstreamCompletion) void {
            const child: *Child = @ptrCast(@alignCast(ctx));
            const self = child.parent;
            self.retain();
            defer self.release();

            var completion = switch (completion_in) {
                .failed, .rejected => |err| if (isTerminalControlError(err)) async_operation.UpstreamCompletion.canceled else completion_in,
                else => completion_in,
            };
            var final_completion: ?async_operation.UpstreamCompletion = null;
            var cancel_others = false;
            var try_next = false;
            var should_release_op_ref = false;

            self.mutex.lockUncancelable(self.group.io);
            if (!child.active) {
                completion.deinit();
                self.mutex.unlock(self.group.io);
                return;
            }
            child.active = false;
            self.active_count -= 1;

            if (self.final_sent) {
                completion.deinit();
                should_release_op_ref = self.active_count == 0 and !self.submitting_initial;
            } else if (self.canceling) {
                completion.deinit();
                if (self.active_count == 0 and !self.submitting_initial) {
                    self.final_sent = true;
                    if (self.published) {
                        final_completion = .canceled;
                    } else {
                        self.pending_final = .canceled;
                    }
                    should_release_op_ref = true;
                }
            } else switch (completion) {
                .ok => {
                    self.final_sent = true;
                    _ = self.group.race_winner_total.fetchAdd(1, .monotonic);
                    _ = self.group.race_winner_index_sum.fetchAdd(child.member_index, .monotonic);
                    _ = self.group.race_member_count_sum.fetchAdd(self.members.len, .monotonic);
                    if (self.published) {
                        final_completion = completion;
                    } else {
                        self.pending_final = completion;
                    }
                    completion = .canceled;
                    cancel_others = true;
                    should_release_op_ref = self.active_count == 0 and !self.submitting_initial;
                },
                .canceled => {
                    completion.deinit();
                    self.canceling = true;
                    cancel_others = true;
                    if (self.active_count == 0 and !self.submitting_initial) {
                        self.final_sent = true;
                        if (self.published) {
                            final_completion = .canceled;
                        } else {
                            self.pending_final = .canceled;
                        }
                        should_release_op_ref = true;
                    }
                },
                .failed, .rejected => {
                    completion.deinit();
                    try_next = true;
                },
            }
            self.mutex.unlock(self.group.io);

            if (try_next) {
                var submit_err: ?anyerror = null;
                const submitted = self.submitNext() catch |err| blk: {
                    submit_err = err;
                    break :blk false;
                };
                if (!submitted) {
                    self.mutex.lockUncancelable(self.group.io);
                    if (!self.final_sent and self.active_count == 0 and !self.submitting_initial) {
                        self.final_sent = true;
                        const resolved: async_operation.UpstreamCompletion = if (self.canceling)
                            .canceled
                        else if (submit_err) |err|
                            exhaustedCompletion(err)
                        else
                            .{ .failed = error.AllUpstreamsFailed };
                        if (self.published) {
                            final_completion = resolved;
                        } else {
                            self.pending_final = resolved;
                        }
                        should_release_op_ref = true;
                    }
                    self.mutex.unlock(self.group.io);
                }
            }

            if (cancel_others) {
                self.removeFromGroup();
                _ = self.cancelAllActiveChildren(child);
            }

            if (final_completion) |final| {
                self.removeFromGroup();
                self.completion_fn(self.completion_ctx, generation, final);
            }

            if (should_release_op_ref) {
                // Release the active operation ownership ref once all children are done.
                self.release();
            }
        }
    };
}

fn RaceCancel(comptime GroupType: type) type {
    return struct {
        group: *GroupType,
        op_id: u64,

        fn cancel(self: *@This()) void {
            var ctx_opt: ?*RaceAsyncContext(GroupType) = null;
            self.group.async_mutex.lockUncancelable(self.group.io);
            if (self.group.race_async_ops.fetchRemove(self.op_id)) |entry| {
                ctx_opt = entry.value;
                entry.value.retain();
            }
            self.group.async_mutex.unlock(self.group.io);

            const ctx = ctx_opt orelse return;
            defer ctx.release();

            ctx.mutex.lockUncancelable(self.group.io);
            ctx.canceling = true;
            ctx.mutex.unlock(self.group.io);

            _ = ctx.cancelAllActiveChildren(null);
        }
    };
}

pub fn submitRaceAsync(comptime GroupType: type, group: *GroupType, req: async_operation.AsyncSubmitRequest, members: []const Upstream) !async_operation.AsyncOperation {
    const Child = RaceChildContext(GroupType);
    const Context = RaceAsyncContext(GroupType);
    group.race_last_parallelism.store(members.len, .monotonic);

    const ctx = try group.allocator.create(Context);
    var ctx_owned = true;
    errdefer if (ctx_owned) group.allocator.destroy(ctx);

    const children = try group.allocator.alloc(Child, members.len);
    errdefer if (ctx_owned) group.allocator.free(children);
    for (children) |*child| child.* = .{ .parent = ctx };

    const payload = try allocNameAndPacket(group.allocator, req.name, req.query_packet);

    const op_id = group.next_async_id.fetchAdd(1, .monotonic);
    ctx.* = .{
        .group = group,
        .op_id = op_id,
        .members = members,
        .children = children,
        .payload = payload,
        .name_len = req.name.len,
        .request_id = req.request_id,
        .qtype = req.qtype,
        .deadline_ns = req.deadline_ns,
        .generation = req.generation,
        .completion_ctx = req.completion_ctx,
        .completion_fn = req.completion_fn,
        .start_index = group.strategy_ctx.race.nextStartIndex(members.len),
    };
    ctx_owned = false;
    ctx.retain();
    defer ctx.release();

    group.async_mutex.lockUncancelable(group.io);
    group.race_async_ops.put(group.allocator, op_id, ctx) catch |err| {
        group.async_mutex.unlock(group.io);
        ctx.finish_group_on_free = false;
        ctx.release();
        return err;
    };
    group.async_mutex.unlock(group.io);

    var submit_err: ?anyerror = null;
    var launched: usize = 0;
    while (launched < members.len) {
        const submitted = ctx.submitNext() catch |err| blk: {
            submit_err = err;
            break :blk false;
        };
        if (!submitted) break;
        launched += 1;
    }

    if (launched == 0) {
        // Nothing was ever submitted; caller gets synchronous error.
        ctx.removeFromGroup();
        ctx.finish_group_on_free = false;
        ctx.release();
        return if (submit_err) |err| err else error.AllUpstreamsFailed;
    }

    const operation = async_operation.AsyncOperation.init(RaceCancel(GroupType), .{
        .group = group,
        .op_id = op_id,
    }, RaceCancel(GroupType).cancel);
    const cancel_after_publish = req.publishOperation(operation);

    var final_completion: ?async_operation.UpstreamCompletion = null;
    var release_op_ref = false;
    ctx.mutex.lockUncancelable(group.io);
    ctx.published = true;
    ctx.submitting_initial = false;
    if (ctx.pending_final) |pending| {
        final_completion = pending;
        ctx.pending_final = null;
    }
    const active_now = ctx.active_count;
    if (active_now == 0) {
        if (!ctx.final_sent) {
            ctx.final_sent = true;
            final_completion = if (ctx.canceling or cancel_after_publish)
                .canceled
            else if (submit_err) |err|
                exhaustedCompletion(err)
            else
                .{ .failed = error.AllUpstreamsFailed };
        }
        release_op_ref = true;
    }
    ctx.mutex.unlock(group.io);

    if (cancel_after_publish and final_completion == null) {
        var cancel_operation = operation;
        cancel_operation.cancel();
    }

    if (final_completion) |final| {
        ctx.removeFromGroup();
        ctx.completion_fn(ctx.completion_ctx, ctx.generation, final);
    }
    if (release_op_ref) {
        ctx.release();
    }
    return operation;
}
