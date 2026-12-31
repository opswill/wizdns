// EDNS OPT record builder.
const std = @import("std");
const types = @import("types.zig");

pub fn fromEdns(edns_opt: *const types.EdnsOpt, allocator: std.mem.Allocator) !EdnsOptBuilder {
    var builder = EdnsOptBuilder.init(allocator);
    errdefer builder.deinit();

    builder.udp_size = edns_opt.udp_size;
    builder.extended_rcode = edns_opt.extended_rcode;
    builder.version = edns_opt.version;
    builder.dnssec_ok = edns_opt.dnssec_ok;
    builder.z = edns_opt.z;

    var it = @import("parser.zig").OptionIterator.init(edns_opt.raw_options);
    while (try it.next()) |option| try builder.addOption(option.code, try allocator.dupe(u8, option.data));
    for (edns_opt.options) |option| {
        const data = try allocator.dupe(u8, option.data);
        try builder.addOption(option.code, data);
    }

    return builder;
}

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

    /// Takes ownership of data even if insertion fails.
    pub fn addOption(self: *EdnsOptBuilder, code: types.OptionCode, data: []u8) !void {
        errdefer self.allocator.free(data);
        try self.options.append(self.allocator, .{
            .code = code,
            .data = data,
        });
    }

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

    pub fn setEcs(self: *EdnsOptBuilder, ecs: *const types.EcsOption) !void {
        self.removeOption(.CLIENT_SUBNET);

        const ecs_data = try ecs.serialize(self.allocator);
        try self.addOption(.CLIENT_SUBNET, ecs_data);
    }

    pub fn removeEcs(self: *EdnsOptBuilder) void {
        self.removeOption(.CLIENT_SUBNET);
    }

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
