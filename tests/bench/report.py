"""Run local WizDNS benchmarks. With no arguments, measure DNS proxy scenarios, transports and modules."""
import argparse
import csv
import hashlib
import json
import os
from pathlib import Path
import platform
import subprocess
import sys


sys.dont_write_bytecode = True
from results import CORE, COUNTS, DIMENSIONS, GAUGES, METRICS, SCHEMA, comparable, read_report


ROOT = Path(__file__).resolve().parents[2]


def duration(ns):
    if ns is None:
        return "-"
    for scale, unit in ((1e9, "s"), (1e6, "ms"), (1e3, "us")):
        if ns >= scale:
            return f"{ns / scale:.2f} {unit}"
    return f"{ns:.1f} ns"


def count(value):
    return "-" if value is None else f"{value:,.1f}".rstrip("0").rstrip(".")


def header(suite, repeated):
    if suite in CORE:
        print(f"\n=== {suite.capitalize()} | median per operation ===")
        print(f"{'Module':<16}{'Operation':<26}{'Unit':<12}{'Time/op':>12}{'Ops/s':>15}" +
              ("   Min .. max (time/op)" if repeated else ""))
        return
    print(f"\n=== {suite.capitalize()} | medians of complete samples ===")
    print(f"{'Route':<16}{'Workload':<19}{'W/C':>5}{'QPS':>10}{'p50':>12}{'p99':>12}{'p99.9':>12}"
          f"{'Fwd':>8}{'Hits':>8}{'Reject':>8}{'CPU us/q':>11}" + ("   Min .. max (QPS)" if repeated else ""))


def label(row):
    if row["suite"] in CORE:
        return f"{row.get('module', '-'):<16}{row['workload'].replace('_', ' '):<26}{row.get('unit', '-'):<12}"
    local = row["workload"] in ("cache_default", "cache_time", "cache", "rule", "resource", "reply", "negative", "nodata", "working_set")
    route = row["protocol"] + " -> " + ("local" if local else row["upstream"])
    workload = {"cache_default": "default cache", "cache": "routed cache", "rule": "block", "resource": "resource block",
                "retry_mark": "second pass"}.get(row["workload"], row["workload"].replace("_", " "))
    if row["profile"] == "mixed_http":
        route = "H1+H2+H3 -> udp"
    elif row["profile"] == "direct":
        return f"{'direct UDP':<16}{'fixture baseline':<19}{'-/1':>5}"
    elif row["profile"] in ("reconnect", "resumed", "connections", "upstream_limit"):
        workload = row["profile"].replace("_", " ")
    if row["profile"] in ("reconnect", "resumed"):
        workload += f" x{row['queries_per_client']}"
    return f"{route:<16}{workload:<19}{row['workers']:>3}/{row['clients']}"


def display(row):
    name = label(row)
    core = row["suite"] in CORE
    if row["complete"]:
        spread = ""
        if row["complete"] > 1:
            metric = "ns_per_op" if core else "success_qps"
            values = [sample[metric] for sample in row["samples"]]
            render = duration if core else count
            spread = f"   {render(min(values))} .. {render(max(values))}"
        if core:
            print(f"{name}{duration(row['ns_per_op']):>12}{row['ops_per_second']:>15,.0f}{spread}")
        else:
            print(f"{name}{row['success_qps']:>10,.0f}{duration(row['p50_ns']):>12}{duration(row['p99_ns']):>12}{duration(row['p999_ns']):>12}"
                  f"{count(row['forwarded']):>8}{count(row['cache_hits']):>8}{count(row['median_rejections']):>8}"
                  f"{count(row['cpu_us_per_query']):>11}{spread}")
    if row["failed"]:
        print(f"{name}  FAIL  {row['failed']} sample(s)  {row['errors']}")
    if row["missing"]:
        print(f"{name}  INCOMPLETE  {row['missing']} missing sample(s)")
    if (row["failed"] or row["suite"] == "pressure") and "drain_fail" in row:
        drops = (f"ingress drops {row['ingress_drops']}, result drops {row['result_drops']}, "
                 if row["ingress_drops"] or row["result_drops"] else "")
        print(f"  completed {row['completed']}/{row['submitted']} submitted, unfinished {row['unfinished']}, "
              f"{drops}admission {row['admission_rejections']}, connections {row['connection_rejections']}, "
              f"streams {row['stream_rejections']}, budget {row['budget_rejections']}, "
              f"drain failures {row['drain_fail']}, recovery {row['recovery_pass']} ok / {row['recovery_fail']} failed")


def summary_path(output):
    return output.with_name(output.name + ".summary.csv")


def same_path(a, b):
    return a.resolve() == b.resolve() or (a.exists() and b.exists() and a.samefile(b))


def write_summary(output):
    meta, plan, groups = read_report(output)
    csv_path = summary_path(output)
    context = {k: meta[k] for k in ("host", "optimize", "samples", "queries_per_client")}
    context["warmup_per_client"] = plan["warmup"]
    with csv_path.open("w", encoding="utf-8", newline="") as dest:
        fields = [*context, *DIMENSIONS, "complete", "failed", "missing", "errors", "successes", "rejections",
                  *COUNTS, *GAUGES, *METRICS]
        writer = csv.DictWriter(dest, fields)
        writer.writeheader()
        previous = None
        for row in groups:
            data = {key: row[key] for key in fields if key in row and key != "samples"}
            if row["suite"] in CORE:
                data.update(queries_per_client=None, warmup_per_client=None, successes=None, rejections=None)
            if row.get("profile") == "direct":
                data.update(listener_q=None, server_u=None, workers=None)
            writer.writerow({**context, **data})
            if previous != row["suite"]:
                previous = row["suite"]
                header(previous, meta["samples"] > 1)
            display(row)
    complete, failed, missing = (sum(g[key] for g in groups) for key in ("complete", "failed", "missing"))
    print(f"\nSamples: {complete} complete, {failed} failed, {missing} missing")
    if plan["network"]:
        print(f"DNS queries in complete samples: {sum(g['successes'] for g in groups):,} successful, "
              f"{sum(g['rejections'] for g in groups):,} rejected")
        if meta["suite"] == "pressure":
            for field in ("submitted", "completed", "unfinished", "ingress_drops", "result_drops", "stream_rejections", "recovery_pass", "recovery_fail", "drain_fail"):
                print(f"  {field.replace('_', ' '):<23}{sum(g.get(field, 0) for g in groups):>10,}")
        if any(0 < g["successes"] < 100 * g["complete"] for g in groups):
            print("For fewer than 100 successes, nearest-rank p99 is the observed maximum.")
        if any(0 < g["successes"] < 1000 * g["complete"] for g in groups):
            print("For fewer than 1000 successes, nearest-rank p99.9 is the observed maximum.")
        low = sum(g["complete"] > 0 and g["cpu_us_per_query"] is None and g.get("profile") != "direct"
                  for g in groups if g["suite"] not in CORE)
        if low:
            print(f"CPU unavailable or below resolution in {low} case(s). Increase --queries for CPU comparisons.")
    print(f"JSONL: {output}\nCSV:   {csv_path}")
    return failed == missing == 0 and complete > 0


def compare(before, after):
    old, new = read_report(before), read_report(after)
    comparable(old, new)
    print("=== WizDNS benchmark comparison | relative change, after vs before ===")
    print("Network rows use QPS. Module rows use time per operation. Ranges cover observed samples.")
    print(f"{'Case':<54}{'Before':>13}{'After':>13}{'Change':>10}{'p99':>10}{'p99.9':>10}{'CPU/q':>10}{'RSS':>10}  Ranges")
    for left, right in zip(old[2], new[2]):
        def change(key):
            a, b = left[key], right[key]
            return "-" if not a or b is None else f"{(b/a-1)*100:+.1f}%"
        core = left["suite"] in CORE
        metric = "ns_per_op" if core else "success_qps"
        render = duration if core else count
        ranges = [[s[metric] for s in r["samples"]] for r in (left, right)]
        overlap = max(map(min, ranges)) <= min(map(max, ranges))
        note = "single sample" if len(ranges[0]) < 2 else ("overlap" if overlap else "separate")
        name = left["suite"] + " " + label(left).rstrip()
        print(f"{name:<54}{render(left[metric]):>13}{render(right[metric]):>13}{change(metric):>10}"
              f"{change('p99_ns'):>10}{change('p999_ns'):>10}{change('cpu_us_per_query'):>10}{change('rss_mib'):>10}  {note}")


def tree_hash(directory, pattern):
    digest = hashlib.sha256()
    for path in sorted((ROOT / directory).rglob(pattern)):
        if path.is_file():
            digest.update(path.relative_to(ROOT).as_posix().encode() + b"\0" + path.read_bytes() + b"\0")
    return digest.hexdigest()


def main():
    if len(sys.argv) > 1 and sys.argv[1] == "compare":
        parser = argparse.ArgumentParser(description="Compare two compatible JSONL reports offline.")
        parser.add_argument("before", type=Path)
        parser.add_argument("after", type=Path)
        args = parser.parse_args(sys.argv[2:])
        compare(args.before, args.after)
        return
    parser = argparse.ArgumentParser(prog="zig build bench --", description=__doc__,
                                     epilog="Example: zig build bench -Doptimize=fast -- proxy --samples 3 --queries 1000")
    for name in ("binary", "client", "optimize", "zig_version"):
        parser.add_argument(name, help=argparse.SUPPRESS)
    parser.add_argument("suite", nargs="?", choices=("quick", "core", "proxy", "listener", "upstream", "cache", "rules", "pressure", "all"), default="quick",
                        help="quick (default overview), core (in-process), proxy (DNS policy and routing), listener (full matrix), upstream (transports and strategies), cache (working sets), rules (indexes), pressure (overload and recovery), all (regular suites)")
    parser.add_argument("--samples", type=int, default=1, help="repetitions per case (default 1)")
    parser.add_argument("--queries", type=int, help="timed DNS queries per client (default 100)")
    parser.add_argument("--inflight", type=int, help="outstanding DNS queries per client (1..16, default 16)")
    parser.add_argument("--output", type=Path, help="replace JSONL and companion CSV (default .zig-cache/bench-<suite>.jsonl)")
    args = parser.parse_args()
    if args.suite in CORE and (args.queries is not None or args.inflight is not None):
        parser.error("--queries and --inflight only apply to DNS benchmarks")
    if args.queries is None:
        args.queries = 100
    if args.inflight is None:
        args.inflight = 16
    if args.samples < 1 or args.queries < 1:
        parser.error("samples and queries must be positive")
    if not 1 <= args.inflight <= 16:
        parser.error("inflight must be 1..16")
    binary, client = Path(args.binary).resolve(), Path(args.client).resolve()
    output = (args.output or ROOT / ".zig-cache" / f"bench-{args.suite}.jsonl").resolve()
    report = Path(__file__).resolve()
    protected = (binary, client, report, report.with_name("results.py"))
    csv_path = summary_path(output)
    if same_path(output, csv_path):
        parser.error("JSONL and CSV outputs must be different files")
    if any(same_path(dest, path) for dest in (output, csv_path) for path in protected):
        parser.error("--output conflicts with the benchmark program")
    output.parent.mkdir(parents=True, exist_ok=True)
    network = args.suite not in CORE
    tick = 1 / os.sysconf("SC_CLK_TCK") if sys.platform.startswith("linux") else None
    method = hashlib.sha256()
    for directory, pattern in (("tests/bench", "*.zig"), ("tests/bench", "report.py"), ("tests/bench", "results.py"),
                               ("tests/support", "*.zig"),
                               ("tests/cases/support", "*.zig")):
        method.update(tree_hash(directory, pattern).encode())
    metadata = dict(schema=SCHEMA, method_sha256=method.hexdigest(), cpu_tick_seconds=tick, suite=args.suite, samples=args.samples, optimize=args.optimize, zig=args.zig_version,
                    host=platform.platform(), machine=platform.machine(), logical_cpus=os.cpu_count(),
                    client_sha256=hashlib.sha256(client.read_bytes()).hexdigest(),
                    product_sha256=hashlib.sha256(binary.read_bytes()).hexdigest(),
                    src_tree_sha256=tree_hash("src", "*"), test_zig_tree_sha256=tree_hash("tests", "*.zig"),
                    report_sha256=hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
                    queries_per_client=args.queries if network else None,
                    requested_inflight_per_client=args.inflight if network else None)
    output.write_text(json.dumps({"metadata": metadata}) + "\n", encoding="utf-8")
    env = os.environ.copy()
    env.update(WIZDNS_TEST_BIN=str(binary), WIZDNS_BENCH_OUTPUT=str(output), WIZDNS_BENCH_SUITE=args.suite,
               WIZDNS_BENCH_SAMPLES=str(args.samples), WIZDNS_BENCH_QUERIES=str(args.queries), WIZDNS_BENCH_INFLIGHT=str(args.inflight))
    print(f"=== WizDNS bench | {args.suite} | {args.optimize} | {args.samples} sample(s) per case ===")
    if network:
        print(f"Per client  up to {args.queries:,} timed queries, up to {args.inflight} in flight")
        print("W/C = workers/clients    Fwd = upstream queries    Hits = cache hits    Reject = refusals")
    sys.stdout.flush()
    result = subprocess.run([str(client)], cwd=ROOT, env=env)
    complete = write_summary(output)
    sys.exit(result.returncode or (0 if complete else 1))


if __name__ == "__main__":
    try:
        main()
    except (OSError, KeyError, ValueError, TypeError, ZeroDivisionError) as error:
        sys.exit(f"Benchmark report error: {error}")
