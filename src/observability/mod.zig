// observability/mod.zig - logger/metrics exports

pub const logger = @import("logger.zig");
pub const metrics = @import("metrics.zig");
pub const metrics_registry = @import("metrics_registry.zig");
pub const event_backend = @import("event_backend.zig");
