// ingress/doh/request/errors.zig - DoH semantic error to response mapping.

const response_types = @import("../response/types.zig");
const validate_mod = @import("validate.zig");

pub fn validationErrorResponse(err: validate_mod.ValidateRequestMetaError, h3_pseudo_style: bool) response_types.DoHResponse {
    const status: u16 = switch (err) {
        error.UnsupportedMethod => 405,
        else => 400,
    };
    const message = switch (err) {
        error.MissingMethod => if (h3_pseudo_style) "missing :method" else "missing method",
        error.MissingPath => if (h3_pseudo_style) "missing :path" else "missing path",
        error.MissingContentType => "missing content-type",
        error.InvalidContentType => "invalid content-type",
        error.UnsupportedMethod => "unsupported method",
    };
    return response_types.textError(status, message);
}
