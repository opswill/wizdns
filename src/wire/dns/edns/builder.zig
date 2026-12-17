// src/wire/dns/edns/builder.zig - EDNS OPT 记录构建器
const std = @import("std");
const types = @import("types.zig");

/// 从现有 EDNS 创建构建器
pub fn fromEdns(edns_opt: *const types.EdnsOpt, allocator: std.mem.Allocator) !EdnsOptBuilder {
    var builder = EdnsOptBuilder.init(allocator);
    errdefer builder.deinit();

    builder.udp_size = edns_opt.udp_size;
    builder.extended_rcode = edns_opt.extended_rcode;
    builder.version = edns_opt.version;
    builder.dnssec_ok = edns_opt.dnssec_ok;
    builder.z = edns_opt.z;

    // 复制现有选项
    for (edns_opt.options) |option| {
        const data = try allocator.dupe(u8, option.data);
        errdefer allocator.free(data);
        try builder.options.append(allocator, .{
            .code = option.code,
            .data = data,
        });
    }

    return builder;
}

/// EDNS OPT 记录构建器
pub const EdnsOptBuilder = struct {
    allocator: std.mem.Allocator,
    udp_size: u16 = 4096,
    extended_rcode: u8 = 0,
    version: u8 = 0,
    dnssec_ok: bool = false,
    z: u15 = 0,
    options: std.ArrayList(types.EdnsOption),

    pub fn init(allocator: std.mem.Allocator) EdnsOptBuilder {
        return .{
            .allocator = allocator,
            .options = std.ArrayList(types.EdnsOption).empty,
        };
    }

    pub fn deinit(self: *EdnsOptBuilder) void {
        for (self.options.items) |option| {
            self.allocator.free(option.data);
        }
        self.options.deinit(self.allocator);
    }

    /// 添加选项（接收 owned data）
    ///
    ///
    /// - 该函数接收的 data 必须是由 allocator 分配的可释放内存；builder.deinit 会负责释放。
    /// - 这样可以避免“serialize -> dupe -> leak”的重复分配与泄漏。
    pub fn addOption(self: *EdnsOptBuilder, code: types.OptionCode, data: []u8) !void {
        errdefer self.allocator.free(data);
        try self.options.append(self.allocator, .{
            .code = code,
            .data = data,
        });
    }

    /// 删除指定类型的所有选项
    pub fn removeOption(self: *EdnsOptBuilder, code: types.OptionCode) void {
        var kept: usize = 0;
        for (self.options.items) |option| {
            if (option.code == code) {
                self.allocator.free(option.data);
            } else {
                self.options.items[kept] = option;
                kept += 1;
            }
        }
        self.options.items.len = kept;
    }

    /// 添加或更新 ECS 选项
    pub fn setEcs(self: *EdnsOptBuilder, ecs: *const types.EcsOption) !void {
        // 先删除现有的 ECS
        self.removeOption(.CLIENT_SUBNET);

        // 序列化并添加新的 ECS
        const ecs_data = try ecs.serialize(self.allocator);
        try self.addOption(.CLIENT_SUBNET, ecs_data);
    }

    /// 删除 ECS 选项
    pub fn removeEcs(self: *EdnsOptBuilder) void {
        self.removeOption(.CLIENT_SUBNET);
    }

    /// 构建 EDNS OPT 记录
    pub fn build(self: *EdnsOptBuilder) !types.EdnsOpt {
        // Transfer both the option array and its payloads; failure retains ownership.
        const options_slice = try self.options.toOwnedSlice(self.allocator);

        return types.EdnsOpt{
            .udp_size = self.udp_size,
            .extended_rcode = self.extended_rcode,
            .version = self.version,
            .dnssec_ok = self.dnssec_ok,
            .z = self.z,
            .options = options_slice,
        };
    }
};
