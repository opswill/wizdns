// Listener startup and process stop capabilities borrowed from the listener manager.
const startup = @import("../startup_latch.zig");
const stop = @import("../stop_source.zig");

pub const Context = struct {
    startup_latch: *startup.StartupLatch,
    stop_source: *stop.Source,
    queries: *@import("../capacity.zig").Capacity,
    connections: *@import("../capacity.zig").Capacity,
    report_query_capacity: bool,
};
