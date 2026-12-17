// Runs data-driven local process contracts from embedded case files.

const execute = @import("../support/case_execute.zig");
const spec = @import("../support/case_spec.zig");

test "case: cases/udp_reject_nxdomain" {
    const files = spec.CaseFiles{
        .name = "udp_reject_nxdomain",
        .config_json = @embedFile("../data/udp_reject_nxdomain/config.json"),
        .queries_json = @embedFile("../data/udp_reject_nxdomain/queries.json"),
        .expect_json = @embedFile("../data/udp_reject_nxdomain/expect.json"),
    };

    try execute.runCase(files);
}

test "case: cases/udp_basic_reply_rcode" {
    const files = spec.CaseFiles{
        .name = "udp_basic_reply_rcode",
        .config_json = @embedFile("../data/udp_basic_reply_rcode/config.json"),
        .queries_json = @embedFile("../data/udp_basic_reply_rcode/queries.json"),
        .expect_json = @embedFile("../data/udp_basic_reply_rcode/expect.json"),
    };

    try execute.runCase(files);
}

test "case: cases/udp_forward_to_mock" {
    const files = spec.CaseFiles{
        .name = "udp_forward_to_mock",
        .config_json = @embedFile("../data/udp_forward_to_mock/config.json"),
        .queries_json = @embedFile("../data/udp_forward_to_mock/queries.json"),
        .expect_json = @embedFile("../data/udp_forward_to_mock/expect.json"),
    };

    try execute.runCase(files);
}

test "case: cases/tcp_basic" {
    const files = spec.CaseFiles{
        .name = "tcp_basic",
        .config_json = @embedFile("../data/tcp_basic/config.json"),
        .queries_json = @embedFile("../data/tcp_basic/queries.json"),
        .expect_json = @embedFile("../data/tcp_basic/expect.json"),
    };

    try execute.runCase(files);
}

test "case: cases/dot_basic" {
    const files = spec.CaseFiles{
        .name = "dot_basic",
        .config_json = @embedFile("../data/dot_basic/config.json"),
        .queries_json = @embedFile("../data/dot_basic/queries.json"),
        .expect_json = @embedFile("../data/dot_basic/expect.json"),
    };

    try execute.runCase(files);
}

test "case: cases/doh_basic" {
    const files = spec.CaseFiles{
        .name = "doh_basic",
        .config_json = @embedFile("../data/doh_basic/config.json"),
        .queries_json = @embedFile("../data/doh_basic/queries.json"),
        .expect_json = @embedFile("../data/doh_basic/expect.json"),
    };

    try execute.runCase(files);
}

test "case: cases/doh3_basic" {
    const files = spec.CaseFiles{
        .name = "doh3_basic",
        .config_json = @embedFile("../data/doh3_basic/config.json"),
        .queries_json = @embedFile("../data/doh3_basic/queries.json"),
        .expect_json = @embedFile("../data/doh3_basic/expect.json"),
    };

    try execute.runCase(files);
}

test "case: cases/doq_basic" {
    const files = spec.CaseFiles{
        .name = "doq_basic",
        .config_json = @embedFile("../data/doq_basic/config.json"),
        .queries_json = @embedFile("../data/doq_basic/queries.json"),
        .expect_json = @embedFile("../data/doq_basic/expect.json"),
    };

    try execute.runCase(files);
}

test "case: cases/udp_request_qtype_split" {
    const files = spec.CaseFiles{
        .name = "udp_request_qtype_split",
        .config_json = @embedFile("../data/udp_request_qtype_split/config.json"),
        .queries_json = @embedFile("../data/udp_request_qtype_split/queries.json"),
        .expect_json = @embedFile("../data/udp_request_qtype_split/expect.json"),
    };

    try execute.runCase(files);
}

test "case: cases/udp_request_edns_match" {
    const files = spec.CaseFiles{
        .name = "udp_request_edns_match",
        .config_json = @embedFile("../data/udp_request_edns_match/config.json"),
        .queries_json = @embedFile("../data/udp_request_edns_match/queries.json"),
        .expect_json = @embedFile("../data/udp_request_edns_match/expect.json"),
    };

    try execute.runCase(files);
}

test "case: cases/udp_request_continue_mark" {
    const files = spec.CaseFiles{
        .name = "udp_request_continue_mark",
        .config_json = @embedFile("../data/udp_request_continue_mark/config.json"),
        .queries_json = @embedFile("../data/udp_request_continue_mark/queries.json"),
        .expect_json = @embedFile("../data/udp_request_continue_mark/expect.json"),
    };

    try execute.runCase(files);
}

test "case: cases/udp_response_answer_match_modify" {
    const files = spec.CaseFiles{
        .name = "udp_response_answer_match_modify",
        .config_json = @embedFile("../data/udp_response_answer_match_modify/config.json"),
        .queries_json = @embedFile("../data/udp_response_answer_match_modify/queries.json"),
        .expect_json = @embedFile("../data/udp_response_answer_match_modify/expect.json"),
    };

    try execute.runCase(files);
}

test "case: cases/udp_response_authority_match_accept" {
    const files = spec.CaseFiles{
        .name = "udp_response_authority_match_accept",
        .config_json = @embedFile("../data/udp_response_authority_match_accept/config.json"),
        .queries_json = @embedFile("../data/udp_response_authority_match_accept/queries.json"),
        .expect_json = @embedFile("../data/udp_response_authority_match_accept/expect.json"),
    };

    try execute.runCase(files);
}

test "case: authority response match falls through when the upstream omits NS records" {
    try execute.runCase(.{
        .name = "udp_response_authority_missing",
        .config_json = @embedFile("../data/udp_response_authority_match_accept/config.json"),
        .queries_json = @embedFile("../data/udp_response_authority_match_accept/queries.json"),
        .expect_json =
        \\{"mock_udp":{"fixed_a":{"answer_ip":"10.0.0.9"}},"expect":[{"rcode":2}]}
        ,
    });
}

test "case: cases/udp_reject_drop" {
    const files = spec.CaseFiles{
        .name = "udp_reject_drop",
        .config_json = @embedFile("../data/udp_reject_drop/config.json"),
        .queries_json = @embedFile("../data/udp_reject_drop/queries.json"),
        .expect_json = @embedFile("../data/udp_reject_drop/expect.json"),
    };

    try execute.runCase(files);
}
