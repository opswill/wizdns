// platform/mod.zig - 平台层模块入口
//
// 平台层负责：
// - C 库绑定（OpenSSL, PCRE2, HTTP/2/3, QUIC）
// - 跨平台兼容层
// - 平台相关能力的统一出口

/// C 库绑定
pub const bindings = @import("bindings/mod.zig");

/// 跨平台兼容层
pub const compat = @import("compat/mod.zig");
