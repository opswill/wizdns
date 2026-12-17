// ingress/doh/request/validate.zig - DoH semantic request validation.

const doh = @import("../../../wire/doh.zig");
const types = @import("types.zig");

pub const RequestMeta = struct {
    method: ?types.HttpMethod,
    path: ?[]const u8,
    content_type: ?[]const u8,
};

pub const ValidatedRequestMeta = struct {
    method: types.HttpMethod,
    path: []const u8,
};

pub const ValidateRequestMetaError = error{
    MissingMethod,
    MissingPath,
    MissingContentType,
    InvalidContentType,
    UnsupportedMethod,
};

pub fn validateRequestMeta(meta: RequestMeta) ValidateRequestMetaError!ValidatedRequestMeta {
    const method = meta.method orelse return error.MissingMethod;
    const path = meta.path orelse return error.MissingPath;

    switch (method) {
        .get => {},
        .post => {
            const content_type = meta.content_type orelse return error.MissingContentType;
            if (!doh.isDnsMessageContentType(content_type)) {
                return error.InvalidContentType;
            }
        },
        .other => return error.UnsupportedMethod,
    }

    return .{
        .method = method,
        .path = path,
    };
}
