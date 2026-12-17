// Single shared local test TLS certificate/key fixture for module, integration and network suites.
const tmpdir = @import("../core/tmpdir.zig");

pub const cert_pem = @embedFile("../../fixtures/tls/server.crt");
pub const key_pem = @embedFile("../../fixtures/tls/server.key");

pub fn writeDefaultTlsFixtures(tmp: *tmpdir.Tmp) !void {
    try tmpdir.writeFile(tmp.dir(), "server.crt", cert_pem);
    try tmpdir.writeFile(tmp.dir(), "server.key", key_pem);
}
