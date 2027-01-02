// observability/metrics_recording.zig - MetricsCollector counter updates.

const platform = @import("../platform/mod.zig");
const metrics_atomic = @import("metrics_atomic.zig");
const buckets = @import("metrics_buckets.zig");

const dns_resolve = platform.compat.dns_resolve;
const observeHistogram = metrics_atomic.observeHistogram;
const saturatingDecrement = metrics_atomic.saturatingDecrement;

const SIZE_BUCKETS_BYTES = buckets.SIZE_BUCKETS_BYTES;

const ActionKind = buckets.ActionKind;
const AddressFamily = buckets.AddressFamily;
const ListenerCloseReason = buckets.ListenerCloseReason;
const ListenerProtocol = buckets.ListenerProtocol;
const QtypeBucket = buckets.QtypeBucket;
const RcodeBucket = buckets.RcodeBucket;
const RulePhase = buckets.RulePhase;

pub fn resolveListenerIndex(self: anytype, listener_name: ?[]const u8) ?usize {
    const name = listener_name orelse return null;
    return self.listener_index.get(name);
}

fn resolveUpstreamIndex(self: anytype, upstream_name: []const u8) ?usize {
    return self.upstream_action_index.get(upstream_name);
}

pub fn noteRequest(self: anytype, listener_name: ?[]const u8, source_addr: ?dns_resolve.Address, qtype: u16) void {
    noteRequestByIndex(self, resolveListenerIndex(self, listener_name), source_addr, qtype);
}

pub fn noteRequestByIndex(self: anytype, listener_idx: ?usize, source_addr: ?dns_resolve.Address, qtype: u16) void {
    _ = self.requests_total.fetchAdd(1, .monotonic);

    const family = AddressFamily.fromAddress(source_addr);
    const qtype_bucket = QtypeBucket.fromQtype(qtype);
    const valid_idx: ?usize = if (listener_idx) |idx| if (idx < self.listeners.len) idx else null else null;
    const protocol: ListenerProtocol = if (valid_idx) |idx| self.listeners[idx].protocol else .other;
    const protocol_idx = @backingInt(protocol);
    const family_idx = @backingInt(family);
    const qtype_idx = @backingInt(qtype_bucket);

    _ = self.requests_by_protocol[protocol_idx].fetchAdd(1, .monotonic);

    if (valid_idx) |idx| {
        _ = self.listeners[idx].requests_total.fetchAdd(1, .monotonic);
        _ = self.listeners[idx].requests_by_family[family_idx].fetchAdd(1, .monotonic);
        _ = self.listeners[idx].requests_by_qtype[qtype_idx].fetchAdd(1, .monotonic);
    }

    _ = self.requests_by_family[family_idx].fetchAdd(1, .monotonic);
    _ = self.requests_by_qtype[qtype_idx].fetchAdd(1, .monotonic);
}

pub fn noteFinalResponse(self: anytype, listener_name: ?[]const u8, rcode: u16) void {
    noteFinalResponseByIndex(self, resolveListenerIndex(self, listener_name), rcode);
}

pub fn noteFinalResponseByIndex(self: anytype, listener_idx: ?usize, rcode: u16) void {
    const rcode_bucket = RcodeBucket.fromRcode(rcode);
    _ = self.responses_total.fetchAdd(1, .monotonic);
    _ = self.responses_by_rcode[@backingInt(rcode_bucket)].fetchAdd(1, .monotonic);
    if (listener_idx) |idx| {
        if (idx < self.listeners.len) {
            _ = self.listeners[idx].responses_total.fetchAdd(1, .monotonic);
            _ = self.listeners[idx].responses_by_rcode[@backingInt(rcode_bucket)].fetchAdd(1, .monotonic);
        }
    }
}

pub fn noteAction(self: anytype, action: ActionKind) void {
    const target = switch (action) {
        .forward => &self.action_forward_total,
        .reject => &self.action_reject_total,
        .drop => &self.action_drop_total,
        .reply => &self.action_reply_total,
        .modify => &self.action_modify_total,
        .continue_kind => &self.action_continue_total,
    };
    _ = target.fetchAdd(1, .monotonic);
}

pub fn noteForwardAction(self: anytype, upstream_name: []const u8) void {
    const idx = resolveUpstreamIndex(self, upstream_name) orelse return;
    _ = self.upstream_action_forward_counts[idx].fetchAdd(1, .monotonic);
}

pub fn noteRejectAction(self: anytype, rcode: u8) void {
    const bucket = RcodeBucket.fromRcode(rcode);
    _ = self.action_reject_by_rcode[@backingInt(bucket)].fetchAdd(1, .monotonic);
}

pub fn noteRuleEvaluation(self: anytype, phase: RulePhase) void {
    const target = switch (phase) {
        .request => &self.evaluations_request_total,
        .response => &self.evaluations_response_total,
    };
    _ = target.fetchAdd(1, .monotonic);
}

pub fn noteRuleMatched(self: anytype, phase: RulePhase) void {
    const target = switch (phase) {
        .request => &self.matched_request_total,
        .response => &self.matched_response_total,
    };
    _ = target.fetchAdd(1, .monotonic);
}

pub fn noteRuleNoMatch(self: anytype, phase: RulePhase) void {
    const target = switch (phase) {
        .request => &self.no_match_request_total,
        .response => &self.no_match_response_total,
    };
    _ = target.fetchAdd(1, .monotonic);
}

pub fn noteRuleHit(self: anytype, rule_index: usize) void {
    if (rule_index >= self.rule_hits.len) return;
    _ = self.rule_hits[rule_index].fetchAdd(1, .monotonic);
}

pub fn noteConnectionAccepted(self: anytype, listener_name: []const u8) void {
    const idx = self.listener_index.get(listener_name) orelse return;
    const entry = &self.listeners[idx];

    _ = entry.connections_total.fetchAdd(1, .monotonic);
    const new_active = entry.connections_active.fetchAdd(1, .acq_rel) + 1;

    while (true) {
        const peak = entry.connections_peak.load(.acquire);
        if (peak >= new_active) break;
        if (entry.connections_peak.cmpxchgWeak(peak, new_active, .acq_rel, .acquire) == null) break;
    }
}

pub fn noteConnectionClosed(self: anytype, listener_name: []const u8, reason: ListenerCloseReason) void {
    const idx = self.listener_index.get(listener_name) orelse return;
    const entry = &self.listeners[idx];
    saturatingDecrement(&entry.connections_active);
    _ = entry.close_reason_counts[@backingInt(reason)].fetchAdd(1, .monotonic);
}

pub fn observeRequestDuration(self: anytype, listener_name: ?[]const u8, duration_ns: u64) void {
    observeRequestDurationByIndex(self, resolveListenerIndex(self, listener_name), duration_ns);
}

pub fn observeRequestDurationByIndex(self: anytype, listener_idx: ?usize, duration_ns: u64) void {
    metrics_atomic.observeDurationHistogram(&self.request_duration_counts, duration_ns);
    _ = self.request_duration_sum_ns.fetchAdd(duration_ns, .monotonic);

    if (listener_idx) |idx| {
        if (idx < self.listeners.len) {
            metrics_atomic.observeDurationHistogram(&self.listeners[idx].request_duration_counts, duration_ns);
            _ = self.listeners[idx].request_duration_sum_ns.fetchAdd(duration_ns, .monotonic);
        }
    }
}

pub fn observeRequestSize(self: anytype, size_bytes: usize) void {
    const size_u64: u64 = @intCast(size_bytes);
    observeHistogram(SIZE_BUCKETS_BYTES.len, &SIZE_BUCKETS_BYTES, &self.request_size_counts, size_u64);
    _ = self.request_size_sum_bytes.fetchAdd(size_u64, .monotonic);
}

pub fn observeResponseSize(self: anytype, size_bytes: usize) void {
    const size_u64: u64 = @intCast(size_bytes);
    observeHistogram(SIZE_BUCKETS_BYTES.len, &SIZE_BUCKETS_BYTES, &self.response_size_counts, size_u64);
    _ = self.response_size_sum_bytes.fetchAdd(size_u64, .monotonic);
}
