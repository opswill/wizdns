// Test-owned replacement of a prepared auto candidate with a controllable async driver.
const dns = @import("wizdns").internals.outbound.dns_client;

pub fn replaceActive(auto: *dns.doh_auto_driver.DohAutoAsyncDriver, driver: dns.async_driver.AsyncDriver) void {
    const candidate = &auto.candidates[auto.current_candidate_index];
    candidate.driver.?.deinit();
    candidate.driver = driver;
    auto.inner = driver;
}
