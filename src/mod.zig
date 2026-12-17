// Public production module exports for WizDNS.

pub const platform = @import("platform/mod.zig");
pub const resources = @import("resources/mod.zig");
pub const wire = @import("wire/mod.zig");
pub const observability = @import("observability/mod.zig");
pub const cache = @import("cache/mod.zig");
pub const config = @import("config/mod.zig");
pub const rules = @import("rules/mod.zig");
pub const upstream = @import("upstream/mod.zig");
pub const query = @import("query/mod.zig");
pub const ingress = @import("ingress/mod.zig");
pub const runtime = @import("runtime/mod.zig");
