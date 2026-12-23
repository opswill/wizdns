// POSIX poll and Windows WSAPoll compatibility.

const std = @import("std");
const builtin = @import("builtin");
const socket_mod = @import("socket.zig");
const wsa = @import("winsock.zig");
const timekit = @import("timekit.zig");

pub const socket_t = socket_mod.socket_t;

pub const INVALID_FD = if (builtin.os.tag == .windows)
    wsa.INVALID_SOCKET
else
    @as(std.posix.fd_t, -1);

pub const pollfd = if (builtin.os.tag == .windows)
    wsa.pollfd
else
    std.posix.pollfd;
pub const Events = @FieldType(pollfd, "events");
pub const Revents = @FieldType(pollfd, "revents");

pub const POLL = if (builtin.os.tag == .windows)
    struct {
        pub const IN = wsa.POLL.IN;
        pub const OUT = wsa.POLL.OUT;
        pub const ERR = wsa.POLL.ERR;
        pub const HUP = wsa.POLL.HUP;
        pub const NVAL = wsa.POLL.NVAL;
    }
else
    struct {
        pub const IN = std.posix.POLL.IN;
        pub const OUT = std.posix.POLL.OUT;
        pub const ERR = std.posix.POLL.ERR;
        pub const HUP = std.posix.POLL.HUP;
        pub const NVAL = std.posix.POLL.NVAL;
    };

pub fn hasError(revents: Revents) bool {
    const mask: Revents = @intCast(POLL.ERR | POLL.HUP | POLL.NVAL);
    return (revents & mask) != 0;
}

pub const PollError = error{
    Interrupted,
    InvalidArgument,
    NotSocket,
    PollFailed,
    OutOfMemory,
    NetworkDown,
    SystemResources,
    Unexpected,
};

/// Timeout is in milliseconds. A negative value waits indefinitely.
pub fn poll(fds: []pollfd, timeout: i32) PollError!usize {
    if (builtin.os.tag == .windows) {
        // WSAPoll rejects INVALID_SOCKET. Compact the input and map events back to their slots.
        var invalid_count: usize = 0;
        for (fds) |*pfd| {
            pfd.revents = 0;
            if (pfd.fd == INVALID_FD) invalid_count += 1;
        }

        if (invalid_count == fds.len) {
            if (timeout > 0) timekit.sleepNs(@as(u64, @intCast(timeout)) * std.time.ns_per_ms);
            return 0;
        }

        if (invalid_count == 0) {
            return pollWindowsValid(fds, timeout);
        }

        var valid_buf: [64]pollfd = undefined;
        var index_buf: [64]usize = undefined;
        if (fds.len - invalid_count <= valid_buf.len) {
            const valid = filterWindowsPollFds(fds, valid_buf[0..], index_buf[0..]);
            return pollWindowsFiltered(fds, valid.fds, valid.indices, timeout);
        }

        const valid_fds = try std.heap.page_allocator.alloc(pollfd, fds.len - invalid_count);
        defer std.heap.page_allocator.free(valid_fds);
        const valid_indices = try std.heap.page_allocator.alloc(usize, fds.len - invalid_count);
        defer std.heap.page_allocator.free(valid_indices);

        const valid = filterWindowsPollFds(fds, valid_fds, valid_indices);
        return pollWindowsFiltered(fds, valid.fds, valid.indices, timeout);
    } else {
        return std.posix.poll(fds, timeout);
    }
}

const FilteredWindowsPollFds = struct {
    fds: []pollfd,
    indices: []usize,
};

fn filterWindowsPollFds(fds: []const pollfd, valid_fds: []pollfd, valid_indices: []usize) FilteredWindowsPollFds {
    var count: usize = 0;
    for (fds, 0..) |pfd, idx| {
        if (pfd.fd == INVALID_FD) continue;
        valid_fds[count] = pfd;
        valid_indices[count] = idx;
        count += 1;
    }
    return .{
        .fds = valid_fds[0..count],
        .indices = valid_indices[0..count],
    };
}

fn pollWindowsFiltered(original_fds: []pollfd, valid_fds: []pollfd, valid_indices: []const usize, timeout: i32) !usize {
    const rc = try pollWindowsValid(valid_fds, timeout);
    for (valid_indices, 0..) |idx, i| {
        original_fds[idx].revents = valid_fds[i].revents;
    }
    return rc;
}

fn pollWindowsValid(fds: []pollfd, timeout: i32) !usize {
    // WSAPoll defers POLLNVAL until the timeout when a closed handle shares the
    // batch with a valid socket. Probe without blocking first so poll(2) still
    // reports invalid descriptors immediately. A lone socket is already reported
    // at once, so the probe only pays off for batches.
    if (timeout != 0 and fds.len > 1) {
        if (try probeWindowsInvalid(fds)) |ready| return ready;
        for (fds) |*pfd| pfd.revents = 0;
    }

    const rc = wsa.WSAPoll(
        fds.ptr,
        @intCast(fds.len),
        timeout,
    );
    if (rc == wsa.SOCKET_ERROR) {
        const err = wsa.lastError();
        // WSAPoll rejects an all-invalid batch instead of returning per-slot POLLNVAL.
        if (err == .ENOTSOCK or err == .EINVAL) {
            for (fds) |pfd| {
                if (pfd.events & ~@as(Events, POLL.IN | POLL.OUT) != 0) return error.InvalidArgument;
            }
            const invalid = markInvalidWindowsSockets(fds);
            if (invalid != 0 and (err == .ENOTSOCK or invalid == fds.len)) return invalid;
        }
        return switch (err) {
            .EINTR => error.Interrupted,
            .EINVAL => error.InvalidArgument,
            .ENOTSOCK => error.NotSocket,
            else => error.PollFailed,
        };
    }
    // Include invalid slots even when Winsock's count excludes them.
    return countWindowsRevents(fds);
}

/// Return immediately for any ready slot, including an invalid descriptor.
fn probeWindowsInvalid(fds: []pollfd) !?usize {
    const rc = wsa.WSAPoll(fds.ptr, @intCast(fds.len), 0);
    if (rc == wsa.SOCKET_ERROR) {
        const err = wsa.lastError();
        if (err != .ENOTSOCK and err != .EINVAL) return null;
        for (fds) |pfd| {
            if (pfd.events & ~@as(Events, POLL.IN | POLL.OUT) != 0) return error.InvalidArgument;
        }
        const invalid = markInvalidWindowsSockets(fds);
        return if (invalid != 0) invalid else null;
    }
    const ready = countWindowsRevents(fds);
    return if (ready != 0) ready else null;
}

fn countWindowsRevents(fds: []const pollfd) usize {
    var ready: usize = 0;
    for (fds) |pfd| if (pfd.revents != 0) {
        ready += 1;
    };
    return ready;
}

fn markInvalidWindowsSockets(fds: []pollfd) usize {
    var invalid: usize = 0;
    for (fds) |*pfd| {
        pfd.revents = 0;
        var kind: c_int = 0;
        var len: wsa.socklen_t = @sizeOf(c_int);
        if (wsa.getsockopt(pfd.fd, wsa.SOL.SOCKET, wsa.SO.TYPE, std.mem.asBytes(&kind), &len) == wsa.SOCKET_ERROR and wsa.lastError() == .ENOTSOCK) {
            pfd.revents = POLL.NVAL;
            invalid += 1;
        }
    }
    return invalid;
}
