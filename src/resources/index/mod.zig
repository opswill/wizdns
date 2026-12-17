/// 紧凑结构构建器
///
/// 说明：
/// - 本目录负责把 domain/adguard/sing-box 规则文本编译成紧凑匹配结构。
/// - 运行时匹配逻辑位于 `resources/query/matcher.zig`，此处不承载查询路径。
pub const succinct_set_builder = @import("succinct_set_builder.zig");
pub const domain_builder = @import("domain_builder.zig");
pub const adguard_builder = @import("adguard_builder.zig");
pub const ipset_builder = @import("ipset_builder.zig");
