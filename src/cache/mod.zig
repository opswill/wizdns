// src/cache/mod.zig - 缓存模块导出接口

pub const packet_store = @import("packet_store.zig");
pub const key = @import("key.zig");
pub const policy_epoch = @import("policy_epoch.zig");

pub const PacketCache = packet_store.PacketStore;
pub const ResponseCache = packet_store.PacketStore;
