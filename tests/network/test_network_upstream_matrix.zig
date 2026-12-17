// Public network compatibility tests for network upstream matrix.

const std = @import("std");
const matrix = @import("support/upstream_matrix.zig");

const ProtocolCase = struct {
    label: []const u8,
    candidates: []const matrix.Candidate,
};

const protocol_cases = [_]ProtocolCase{
    .{ .label = "udp", .candidates = &[_]matrix.Candidate{
        .{ .label = "udp-ali", .upstream_json = "{ \"server\": { \"name\": \"ali-udp-v4\", \"protocol\": \"udp\", \"address\": \"223.5.5.5\", \"port\": 53, \"timeout\": 4000 } }", .timeout_ms = 10_000 },
        .{ .label = "udp-cloudflare", .upstream_json = "{ \"server\": { \"name\": \"cloudflare-udp\", \"protocol\": \"udp\", \"address\": \"1.1.1.1\", \"port\": 53, \"timeout\": 4000 } }", .timeout_ms = 10_000 },
        .{ .label = "udp-google", .upstream_json = "{ \"server\": { \"name\": \"google-udp\", \"protocol\": \"udp\", \"address\": \"8.8.8.8\", \"port\": 53, \"timeout\": 4000 } }", .timeout_ms = 10_000 },
    } },
    .{ .label = "tcp", .candidates = &[_]matrix.Candidate{
        .{ .label = "tcp-cloudflare", .upstream_json = "{ \"server\": { \"name\": \"cloudflare-tcp\", \"protocol\": \"tcp\", \"address\": \"1.1.1.1\", \"port\": 53, \"timeout\": 5000 } }", .timeout_ms = 12_000 },
        .{ .label = "tcp-google", .upstream_json = "{ \"server\": { \"name\": \"google-tcp\", \"protocol\": \"tcp\", \"address\": \"8.8.8.8\", \"port\": 53, \"timeout\": 5000 } }", .timeout_ms = 12_000 },
        .{ .label = "tcp-quad9", .upstream_json = "{ \"server\": { \"name\": \"quad9-tcp\", \"protocol\": \"tcp\", \"address\": \"9.9.9.9\", \"port\": 53, \"timeout\": 5000 } }", .timeout_ms = 12_000 },
    } },
    .{ .label = "dot", .candidates = &[_]matrix.Candidate{
        .{ .label = "dot-google", .upstream_json = "{ \"server\": { \"name\": \"google-dot\", \"protocol\": \"dot\", \"address\": \"8.8.4.4\", \"port\": 853, \"tls\": { \"server_name\": \"dns.google\", \"min_version\": \"1.2\", \"insecure_skip_verify\": true }, \"timeout\": 8000 } }", .timeout_ms = 16_000 },
        .{ .label = "dot-cloudflare", .upstream_json = "{ \"server\": { \"name\": \"cloudflare-dot\", \"protocol\": \"dot\", \"address\": \"1.1.1.1\", \"port\": 853, \"tls\": { \"server_name\": \"cloudflare-dns.com\", \"min_version\": \"1.2\", \"insecure_skip_verify\": true }, \"timeout\": 8000 } }", .timeout_ms = 16_000 },
        .{ .label = "dot-adguard", .upstream_json = "{ \"server\": { \"name\": \"adguard-dot\", \"protocol\": \"dot\", \"address\": \"94.140.14.14\", \"port\": 853, \"tls\": { \"server_name\": \"dns.adguard-dns.com\", \"min_version\": \"1.2\", \"insecure_skip_verify\": true }, \"timeout\": 8000 } }", .timeout_ms = 16_000 },
    } },
    .{ .label = "doh2", .candidates = &[_]matrix.Candidate{
        .{ .label = "doh2-google", .upstream_json = "{ \"server\": { \"name\": \"google-doh\", \"protocol\": \"doh\", \"address\": \"8.8.8.8\", \"port\": 443, \"tls\": { \"server_name\": \"dns.google\", \"min_version\": \"1.2\", \"alpn_protocols\": [\"h2\"], \"insecure_skip_verify\": true }, \"timeout\": 8000 } }", .timeout_ms = 16_000 },
        .{ .label = "doh2-cloudflare", .upstream_json = "{ \"server\": { \"name\": \"cloudflare-doh\", \"protocol\": \"doh\", \"address\": \"1.1.1.1\", \"port\": 443, \"tls\": { \"server_name\": \"cloudflare-dns.com\", \"min_version\": \"1.2\", \"alpn_protocols\": [\"h2\"], \"insecure_skip_verify\": true }, \"timeout\": 8000 } }", .timeout_ms = 16_000 },
    } },
    .{ .label = "doh1", .candidates = &[_]matrix.Candidate{
        .{ .label = "doh1-google", .upstream_json = "{ \"server\": { \"name\": \"google-doh1\", \"protocol\": \"doh\", \"address\": \"8.8.8.8\", \"port\": 443, \"tls\": { \"server_name\": \"dns.google\", \"min_version\": \"1.2\", \"alpn_protocols\": [\"http/1.1\"], \"insecure_skip_verify\": true }, \"timeout\": 8000 } }", .timeout_ms = 16_000 },
        .{ .label = "doh1-cloudflare", .upstream_json = "{ \"server\": { \"name\": \"cloudflare-doh1\", \"protocol\": \"doh\", \"address\": \"1.1.1.1\", \"port\": 443, \"tls\": { \"server_name\": \"cloudflare-dns.com\", \"min_version\": \"1.2\", \"alpn_protocols\": [\"http/1.1\"], \"insecure_skip_verify\": true }, \"timeout\": 8000 } }", .timeout_ms = 16_000 },
    } },
    .{ .label = "doh3", .candidates = &[_]matrix.Candidate{
        .{ .label = "doh3-google", .upstream_json = "{ \"server\": { \"name\": \"google-doh3\", \"protocol\": \"doh\", \"address\": \"8.8.8.8\", \"port\": 443, \"tls\": { \"server_name\": \"dns.google\", \"min_version\": \"1.3\", \"alpn_protocols\": [\"h3\"], \"insecure_skip_verify\": true }, \"timeout\": 10000 } }", .timeout_ms = 18_000 },
        .{ .label = "doh3-cloudflare", .upstream_json = "{ \"server\": { \"name\": \"cloudflare-doh3\", \"protocol\": \"doh\", \"address\": \"1.1.1.1\", \"port\": 443, \"tls\": { \"server_name\": \"cloudflare-dns.com\", \"min_version\": \"1.3\", \"alpn_protocols\": [\"h3\"], \"insecure_skip_verify\": true }, \"timeout\": 10000 } }", .timeout_ms = 18_000 },
    } },
    .{ .label = "doq", .candidates = &[_]matrix.Candidate{
        .{ .label = "doq-adguard", .upstream_json = "{ \"server\": { \"name\": \"adguard-doq\", \"protocol\": \"doq\", \"address\": \"94.140.14.14\", \"port\": 853, \"tls\": { \"server_name\": \"dns.adguard-dns.com\", \"min_version\": \"1.3\", \"insecure_skip_verify\": true }, \"timeout\": 10000 } }", .timeout_ms = 20_000 },
        .{ .label = "doq-quad9", .upstream_json = "{ \"server\": { \"name\": \"quad9-doq\", \"protocol\": \"doq\", \"address\": \"9.9.9.9\", \"port\": 853, \"tls\": { \"server_name\": \"dns.quad9.net\", \"min_version\": \"1.3\", \"insecure_skip_verify\": true }, \"timeout\": 10000 } }", .timeout_ms = 20_000 },
    } },
};
test "network: each upstream protocol has a public candidate serving all listener protocols" {
    var case_index: usize = 0;
    for (protocol_cases) |protocol| {
        var failed_labels: [8][]const u8 = undefined;
        var failed_errors: [8]anyerror = undefined;
        var failed_count: usize = 0;
        var last_err: ?anyerror = null;
        var succeeded = false;
        for (protocol.candidates) |candidate| {
            case_index += 1;
            if (try matrix.run(candidate, case_index)) |err| {
                if (failed_count < failed_labels.len) {
                    failed_labels[failed_count] = candidate.label;
                    failed_errors[failed_count] = err;
                    failed_count += 1;
                }
                last_err = err;
                continue;
            }
            succeeded = true;
            break;
        }
        if (!succeeded) {
            // Only a protocol that exhausted every public candidate is noisy;
            // successful protocols print just the test runner's OK line.
            for (failed_labels[0..failed_count], failed_errors[0..failed_count]) |label, err| {
                std.debug.print("[network {s}/{s}] candidate failed: {s}\n", .{ protocol.label, label, @errorName(err) });
            }
            std.debug.print("[network {s}] all public upstream candidates failed\n", .{protocol.label});
            return last_err orelse error.NoPublicUpstreamCandidate;
        }
    }
}
