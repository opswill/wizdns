// upstream/resolver/runtime_poll.zig - fixed-size current socket readiness probes

const platform = @import("../../platform/mod.zig");
const async_driver = @import("../../outbound/dns_client/async_driver.zig");

const compat_poll = platform.compat.poll;

/// Revalidate a returned event against the current socket roles and data interest.
/// Primary terminal errors bypass data interest without implying readable data.
pub fn driverReady(current: async_driver.DriverFd, fd: compat_poll.socket_t, revents: compat_poll.Revents) ?async_driver.DriverReady {
    const primary = fd == current.fd;
    const auxiliary = fd == current.read_watch_fd;
    if (!primary and !auxiliary) return null;
    const input_mask: compat_poll.Revents = @intCast(compat_poll.POLL.IN);
    const output_mask: compat_poll.Revents = @intCast(compat_poll.POLL.OUT);
    const ready: async_driver.DriverReady = .{
        .readable = primary and current.interest.read and (revents & input_mask) != 0,
        .terminal = primary and compat_poll.hasError(revents),
        .auxiliary = auxiliary and ((revents & input_mask) != 0 or compat_poll.hasError(revents)),
        .writable = primary and current.interest.write and (revents & output_mask) != 0,
    };
    return if (ready.hasAny()) ready else null;
}

/// Merge one lane's primary and auxiliary observations before any protocol callback.
pub fn driverReadyBatch(current: async_driver.DriverFd, pfds: []const compat_poll.pollfd) ?async_driver.DriverReady {
    var ready: async_driver.DriverReady = .{};
    for (pfds) |pfd| {
        const observed = driverReady(current, pfd.fd, pfd.revents) orelse continue;
        ready.readable = ready.readable or observed.readable;
        ready.writable = ready.writable or observed.writable;
        ready.auxiliary = ready.auxiliary or observed.auxiliary;
        ready.terminal = ready.terminal or observed.terminal;
    }
    return if (ready.hasAny()) ready else null;
}

pub fn pollEventsFromDriverFd(fd_info: async_driver.DriverFd) compat_poll.Events {
    var ev: compat_poll.Events = 0;
    if (fd_info.interest.read) ev |= @intCast(compat_poll.POLL.IN);
    if (fd_info.interest.write) ev |= @intCast(compat_poll.POLL.OUT);
    // Darwin implements poll with kqueue and registers no filter for an empty
    // event mask, hiding POLLNVAL and POLLHUP. Request read interest so invalid
    // and terminal sockets stay observable; driverReady filters data readiness
    // against the actual interest.
    if (ev == 0) ev = @intCast(compat_poll.POLL.IN);
    return ev;
}
