// Config loader reply validation tests.

const std = @import("std");
const config = @import("wizdns").config;
const tmpdir = @import("../../support/core/tmpdir.zig");

fn loadReply(allocator: std.mem.Allocator, reply_json: []const u8) !std.json.Parsed(config.types.Config) {
    var tmp = tmpdir.Tmp.init();
    defer tmp.deinit();
    const content = try std.mem.concat(allocator, u8, &.{
        \\{"listeners":[{"name":"local","protocol":"udp","port":5353,"address":"127.0.0.1"}],
        \\"upstreams":[{"server":{"name":"u1","address":"127.0.0.1","protocol":"udp","port":53}}],
        \\"rules":[{"name":"r1","request":[{"match":{"qname":{"full":["a.test"]}},"actions":[{"forward":{"upstream":"u1"}}]}],
        \\"response":[{"match":{"rcode":["0"]},"actions":[{"reply":
        ,
        reply_json,
        "}]}]}]}",
    });
    defer allocator.free(content);
    try tmpdir.writeFile(tmp.dir(), "config.json", content);
    const path = try tmp.pathAlloc(allocator, "config.json");
    defer allocator.free(path);
    return config.loader.load(std.testing.io, allocator, path);
}

test "config.loader: reply validation matrix rejects malformed resource and record settings" {
    const cases = [_]struct {
        name: []const u8,
        reply: []const u8,
        expected_error: anyerror,
    }{
        .{
            .name = "reply resource requires NOERROR rcode",
            .reply =
            \\{"rcode":"NXDOMAIN","resource":"h1"}
            ,
            .expected_error = error.ReplyResourceRequiresNoError,
        },
        .{
            .name = "reply resource conflicts with explicit sections",
            .reply =
            \\{"rcode":"0","resource":"h1","answer":[{"name":"a.test","type":"A","data":"1.2.3.4"}]}
            ,
            .expected_error = error.ReplyResourceConflictsWithSections,
        },
        .{
            .name = "reply record A data must be IPv4",
            .reply =
            \\{"rcode":"0","answer":[{"name":"a.test","type":"A","data":"2001:db8::1"}]}
            ,
            .expected_error = error.InvalidReplyRecordDataValue,
        },
        .{
            .name = "reply record AAAA data must be IPv6",
            .reply =
            \\{"rcode":"0","answer":[{"name":"a.test","type":"AAAA","data":"1.2.3.4"}]}
            ,
            .expected_error = error.InvalidReplyRecordDataValue,
        },
        .{
            .name = "reply record TXT data must be string",
            .reply =
            \\{"rcode":"0","answer":[{"name":"a.test","type":"TXT","data":123}]}
            ,
            .expected_error = error.InvalidReplyRecordDataType,
        },
        .{
            .name = "reply record unsupported type",
            .reply =
            \\{"rcode":"0","answer":[{"name":"a.test","type":"CAA","data":"0 issue \"ca.example\""}]}
            ,
            .expected_error = error.UnsupportedReplyRecordType,
        },
        .{
            .name = "reply record ttl must be integer",
            .reply =
            \\{"rcode":"0","answer":[{"name":"a.test","type":"A","ttl":"300","data":"1.2.3.4"}]}
            ,
            .expected_error = error.InvalidReplyRecordTtlType,
        },
        .{
            .name = "reply record MX data must be object",
            .reply =
            \\{"rcode":"0","answer":[{"name":"a.test","type":"MX","data":"mail.example"}]}
            ,
            .expected_error = error.InvalidReplyRecordDataType,
        },
        .{
            .name = "reply record MX missing priority",
            .reply =
            \\{"rcode":"0","answer":[{"name":"a.test","type":"MX","data":{"exchange":"mail.example"}}]}
            ,
            .expected_error = error.InvalidReplyRecordDataValue,
        },
        .{
            .name = "reply record MX invalid priority type",
            .reply =
            \\{"rcode":"0","answer":[{"name":"a.test","type":"MX","data":{"priority":"10","exchange":"mail.example"}}]}
            ,
            .expected_error = error.InvalidReplyRecordDataType,
        },
        .{
            .name = "reply record SOA missing mname",
            .reply =
            \\{"rcode":"0","authority":[{"name":"test.","type":"SOA","data":{"rname":"hostmaster.test.","serial":1,"refresh":2,"retry":3,"expire":4,"minimum":5}}]}
            ,
            .expected_error = error.InvalidReplyRecordDataValue,
        },
        .{
            .name = "reply record SOA negative serial",
            .reply =
            \\{"rcode":"0","authority":[{"name":"test.","type":"SOA","data":{"mname":"ns.test.","rname":"hostmaster.test.","serial":-1,"refresh":2,"retry":3,"expire":4,"minimum":5}}]}
            ,
            .expected_error = error.InvalidReplyRecordDataValue,
        },
        .{
            .name = "reply record SRV missing target",
            .reply =
            \\{"rcode":"0","answer":[{"name":"_svc._tcp.test","type":"SRV","data":{"priority":1,"weight":2,"port":3}}]}
            ,
            .expected_error = error.InvalidReplyRecordDataValue,
        },
        .{
            .name = "reply record SRV port out of range",
            .reply =
            \\{"rcode":"0","answer":[{"name":"_svc._tcp.test","type":"SRV","data":{"priority":1,"weight":2,"port":70000,"target":"target.test"}}]}
            ,
            .expected_error = error.InvalidReplyRecordDataValue,
        },
        .{
            .name = "reply record SRV target must be valid domain",
            .reply =
            \\{"rcode":"0","answer":[{"name":"_svc._tcp.test","type":"SRV","data":{"priority":1,"weight":2,"port":3,"target":""}}]}
            ,
            .expected_error = error.InvalidDomainName,
        },
        .{
            .name = "reply record missing type",
            .reply =
            \\{"rcode":"0","answer":[{"name":"a.test","data":"1.2.3.4"}]}
            ,
            .expected_error = error.MissingReplyRecordRtype,
        },
        .{
            .name = "reply record missing data",
            .reply =
            \\{"rcode":"0","answer":[{"name":"a.test","type":"A"}]}
            ,
            .expected_error = error.MissingReplyRecordData,
        },
        .{
            .name = "reply record CNAME data empty domain",
            .reply =
            \\{"rcode":"0","answer":[{"name":"a.test","type":"CNAME","data":""}]}
            ,
            .expected_error = error.InvalidDomainName,
        },
        .{
            .name = "reply record NS data empty domain",
            .reply =
            \\{"rcode":"0","authority":[{"name":"a.test","type":"NS","data":""}]}
            ,
            .expected_error = error.InvalidDomainName,
        },
        .{
            .name = "reply record PTR data empty domain",
            .reply =
            \\{"rcode":"0","answer":[{"name":"4.3.2.1.in-addr.arpa","type":"PTR","data":""}]}
            ,
            .expected_error = error.InvalidDomainName,
        },
        .{
            .name = "reply record MX priority out of range",
            .reply =
            \\{"rcode":"0","answer":[{"name":"a.test","type":"MX","data":{"priority":65536,"exchange":"mail.test"}}]}
            ,
            .expected_error = error.InvalidReplyRecordDataValue,
        },
        .{
            .name = "reply record MX exchange empty domain",
            .reply =
            \\{"rcode":"0","answer":[{"name":"a.test","type":"MX","data":{"priority":10,"exchange":""}}]}
            ,
            .expected_error = error.InvalidDomainName,
        },
        .{
            .name = "reply record SOA serial out of range",
            .reply =
            \\{"rcode":"0","authority":[{"name":"test.","type":"SOA","data":{"mname":"ns.test.","rname":"hostmaster.test.","serial":4294967296,"refresh":2,"retry":3,"expire":4,"minimum":5}}]}
            ,
            .expected_error = error.InvalidReplyRecordDataValue,
        },
        .{
            .name = "reply record SOA mname empty domain",
            .reply =
            \\{"rcode":"0","authority":[{"name":"test.","type":"SOA","data":{"mname":"","rname":"hostmaster.test.","serial":1,"refresh":2,"retry":3,"expire":4,"minimum":5}}]}
            ,
            .expected_error = error.InvalidDomainName,
        },
        .{
            .name = "reply record SRV target type must be string",
            .reply =
            \\{"rcode":"0","answer":[{"name":"_svc._tcp.test","type":"SRV","data":{"priority":1,"weight":2,"port":3,"target":123}}]}
            ,
            .expected_error = error.InvalidReplyRecordDataType,
        },
        .{
            .name = "reply record SRV negative priority",
            .reply =
            \\{"rcode":"0","answer":[{"name":"_svc._tcp.test","type":"SRV","data":{"priority":-1,"weight":2,"port":3,"target":"target.test"}}]}
            ,
            .expected_error = error.InvalidReplyRecordDataValue,
        },
        .{
            .name = "reply record SRV negative weight",
            .reply =
            \\{"rcode":"0","answer":[{"name":"_svc._tcp.test","type":"SRV","data":{"priority":1,"weight":-2,"port":3,"target":"target.test"}}]}
            ,
            .expected_error = error.InvalidReplyRecordDataValue,
        },
        .{
            .name = "reply record SRV negative port",
            .reply =
            \\{"rcode":"0","answer":[{"name":"_svc._tcp.test","type":"SRV","data":{"priority":1,"weight":2,"port":-3,"target":"target.test"}}]}
            ,
            .expected_error = error.InvalidReplyRecordDataValue,
        },
        .{
            .name = "reply record SOA refresh out of range",
            .reply =
            \\{"rcode":"0","authority":[{"name":"test.","type":"SOA","data":{"mname":"ns.test.","rname":"hostmaster.test.","serial":1,"refresh":4294967296,"retry":3,"expire":4,"minimum":5}}]}
            ,
            .expected_error = error.InvalidReplyRecordDataValue,
        },
        .{
            .name = "reply record SOA retry wrong type",
            .reply =
            \\{"rcode":"0","authority":[{"name":"test.","type":"SOA","data":{"mname":"ns.test.","rname":"hostmaster.test.","serial":1,"refresh":2,"retry":"3","expire":4,"minimum":5}}]}
            ,
            .expected_error = error.InvalidReplyRecordDataType,
        },
    };
    for (cases) |case| {
        if (loadReply(std.testing.allocator, case.reply)) |value| {
            var parsed = value;
            parsed.deinit();
            return error.TestExpectedError;
        } else |err| {
            try std.testing.expectEqual(case.expected_error, err);
        }
    }
}

test "config.loader: reply record missing name defaults to runtime qname" {
    var parsed = try loadReply(std.testing.allocator,
        \\{"rcode":"0","answer":[{"type":"A","data":"1.2.3.4"}]}
    );
    defer parsed.deinit();
    const record = parsed.value.rules[0].response.?[0].actions[0].reply.answer.?[0];
    try std.testing.expectEqual(@as(usize, 0), record.name.len);
}

test "reply defaults and individual records enforce the DNS TTL range" {
    try std.testing.expectError(error.InvalidReplyTtlValue, loadReply(std.testing.allocator,
        \\{"rcode":"NOERROR","ttl":2147483648}
    ));
    try std.testing.expectError(error.InvalidReplyRecordTtlValue, loadReply(std.testing.allocator,
        \\{"rcode":"NOERROR","answer":[{"type":"A","ttl":2147483648,"data":"192.0.2.1"}]}
    ));
}
