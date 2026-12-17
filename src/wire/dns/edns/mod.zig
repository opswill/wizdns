// EDNS module exports.
pub const types = @import("types.zig");
pub const parser = @import("parser.zig");
pub const builder = @import("builder.zig");

// 重新导出常用类型和函数
pub const EdnsOpt = types.EdnsOpt;
pub const EdnsOption = types.EdnsOption;
pub const EcsOption = types.EcsOption;
pub const OptionCode = types.OptionCode;

pub const parseEdnsFromPacket = parser.parseEdnsFromPacket;
pub const udpPayloadSizeFromPacket = parser.udpPayloadSizeFromPacket;
pub const requestOptVersion = parser.requestOptVersion;
pub const findEdnsOption = parser.findEdnsOption;
pub const hasEdnsOption = parser.hasEdnsOption;

pub const EdnsOptBuilder = builder.EdnsOptBuilder;
pub const fromEdns = builder.fromEdns;
