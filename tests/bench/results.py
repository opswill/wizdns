"""Validate the Zig measurement plan before reducing samples or comparing reports."""
import json
from statistics import median


CORE = ("core", "rules")
DIMENSIONS = ("suite", "module", "workload", "unit", "profile", "protocol", "upstream", "workers",
              "clients", "listener_q", "server_u", "inflight_per_client", "backends_before", "backends_after")
METRICS = ("ns_per_op", "ops_per_second", "success_qps", "cpu_us_per_query", "driver_cpu_us_per_query",
           "rss_mib", "peak_rss_mib", "p50_ns", "p95_ns", "p99_ns", "p999_ns", "max_ns", "rejection_p99_ns", "rejection_p999_ns",
           "active_lanes", "connection_reuses", "forwarded", "secondary_queries", "cache_hits", "packet_hits", "response_hits",
           "request_rules", "response_rules", "median_rejections", "connection_probe_ns")
COUNTS = ("submitted", "completed", "unfinished", "servfail", "http_errors", "admission_rejections",
          "ingress_drops", "result_drops", "result_rejections", "budget_rejections", "connection_rejections", "stream_rejections", "native_rejections",
          "id_range_rejections", "failed_forwarded", "recovery_pass", "recovery_fail", "drain_fail")
GAUGES = ("listener_inflight", "upstream_inflight", "streams_at_completion", "streams_after_ack", "streams_after_close",
          "native_bytes_at_completion", "native_bytes_after_close")
SCHEMA = 2


def runtime(stats):
    return stats["listeners"]["bench"]["connections"]["runtime"]


def backends(stats):
    instances = runtime(stats)["wait"]["backend_instances"]
    return " ".join(f"{name}={count}" for name, count in instances.items() if count)


def cpu_cost(seconds, queries, tick):
    # A one-tick error dominates very short samples. Keep the raw counters in JSONL.
    if not queries or seconds <= 0 or (tick and seconds + 1e-9 < 5 * tick):
        return None
    return seconds * 1e6 / queries


def diagnostics(row):
    if "submitted" not in row:
        return {}
    data = dict(submitted=row["submitted"], completed=row["queries"], unfinished=row["submitted"] - row["queries"],
                http_errors=row.get("http_errors", 0), servfail=row.get("servfail", 0),
                failed_forwarded=row["upstream_queries"] if row["status"] == "failed" else 0)
    if "after" not in row:
        return data
    start, end, closed = row["before"], row["after"], row["closed"]
    old, new = runtime(start), runtime(end)

    def delta(key):
        return new[key] - (0 if row["phase"] == "warmup" else old[key])

    data.update(admission_rejections=delta("admission_rejected_ingress_queue"),
                ingress_drops=delta("ingress_queue_dropped"), result_drops=delta("result_queue_dropped"),
                result_rejections=delta("admission_rejected_result_queue"),
                # The dedicated connection probe precedes the timed baseline.
                connection_rejections=new["admission_rejected_connections"],
                stream_rejections=delta("h2_stream_rejected") + delta("quic_stream_rejected"),
                native_rejections=delta("quic_native_rejected"), id_range_rejections=delta("quic_id_range_rejected"),
                budget_rejections=sum(s["budget_rejected_total"] for s in end["upstreams"].values()),
                listener_inflight=closed["listeners"]["bench"]["inflight"],
                upstream_inflight=sum(s["inflight"] for s in closed["upstreams"].values()),
                streams_at_completion=new["quic_stream_used"], streams_after_close=runtime(closed)["quic_stream_used"],
                native_bytes_at_completion=new["quic_native_used_bytes"],
                native_bytes_after_close=runtime(closed)["quic_native_used_bytes"],
                drain_fail=int(not row["drained"]), recovery_pass=int(row["recovery"] is True),
                recovery_fail=int(row["recovery"] is False))
    if row.get("streams_after_ack") is not None:
        data["streams_after_ack"] = row["streams_after_ack"]
    return data


def measurements(row, tick):
    elapsed = row["elapsed_ns"]
    if row["suite"] in CORE:
        operations = row["operations"]
        return dict(ns_per_op=elapsed / operations, ops_per_second=operations * 1e9 / elapsed)
    values = dict(median_rejections=row["rejections"], success_qps=row["successes"] * 1e9 / elapsed,
                  forwarded=row["upstream_queries"], secondary_queries=row.get("secondary_queries"),
                  driver_cpu_us_per_query=cpu_cost(row["driver_cpu_ns"] / 1e9, row["queries"], tick))
    for field in ("p50_ns", "p95_ns", "p99_ns", "p999_ns", "max_ns", "rejection_p99_ns", "rejection_p999_ns", "connection_probe_ns"):
        values[field] = row.get(field)
    if row["profile"] == "direct":
        return values
    before, after = row["before"], row["after"]
    start, end = before["server"], after["server"]
    cpu = sum(end[field] - start[field] for field in ("cpu_user_seconds", "cpu_system_seconds"))
    old, new = before["upstreams"], after["upstreams"]
    rules_before, rules_after = before["rules"]["evaluations"], after["rules"]["evaluations"]
    values.update(cpu_us_per_query=cpu_cost(cpu, row["queries"], tick),
                  rss_mib=end["memory_rss_mb"], peak_rss_mib=end["memory_peak_rss_mb"],
                  request_rules=rules_after["request"] - rules_before["request"],
                  response_rules=rules_after["response"] - rules_before["response"],
                  active_lanes=sum(s["transport_connection_budget_target"] for s in new.values()),
                  connection_reuses=sum(s["connection_reuse_total"] - old[k]["connection_reuse_total"]
                                        for k, s in new.items()))
    for layer in ("packet", "response"):
        if layer in after.get("cache", {}):
            hits = after["cache"][layer]["hits"] - before["cache"][layer]["hits"]
            values[layer + "_hits"] = hits
            values["cache_hits"] = values.get("cache_hits", 0) + hits
    return values


def read_report(path):
    with path.open(encoding="utf-8") as source:
        meta = json.loads(source.readline())["metadata"]
        if meta.get("schema") != SCHEMA:
            raise ValueError("unsupported benchmark report version")
        if type(meta["samples"]) is not int or meta["samples"] < 1:
            raise ValueError("invalid sample count")
        plan = json.loads(source.readline())["plan"]
        groups = {}
        for i, case in enumerate(plan["network"]):
            groups[i] = dict(case)
        for suite, tasks in (("core", plan["tasks"]), ("rules", plan["rules"])):
            for task in tasks:
                groups[suite, task] = dict(suite=suite, workload=task)
        identities = {tuple(case.get(k) for k in DIMENSIONS) for case in groups.values()}
        if not groups or len(identities) != len(groups) or len(groups) != sum(len(plan[k]) for k in ("network", "tasks", "rules")):
            raise ValueError("empty or duplicate measurement plan")
        for group in groups.values():
            group.update(seen=set(), errors=set(), samples=[], failed=0, successes=0, rejections=0)
        for num, line in enumerate(source, 3):
            row = json.loads(line)
            key = row.get("id", (row.get("suite"), row.get("workload")))
            if ("id" in row and type(key) is not int) or key not in groups:
                raise ValueError(f"line {num} has an unplanned case {key}")
            g = groups[key]
            index = row["sample"]
            if type(index) is not int or not 0 <= index < meta["samples"] or index in g["seen"]:
                raise ValueError(f"line {num} has invalid or duplicate sample {index} for {key}")
            g["seen"].add(index)
            if g["suite"] in CORE:
                for field in ("unit", "module"):
                    if g.setdefault(field, row[field]) != row[field]:
                        raise ValueError(f"line {num} changed {field}")
            else:
                row.update(plan["network"][key])
                row.update(row.pop("details"))
                if "after" in row:
                    for phase in ("before", "after"):
                        field = "backends_" + phase
                        value = backends(row[phase])
                        if g.setdefault(field, value) != value:
                            raise ValueError(f"line {num} changed {field}")
                if "queries" in row:
                    planned = g["queries_per_client"] * g["clients"]
                    if not (min(row["successes"], row["rejections"]) >= 0 and
                            0 <= row["queries"] <= row["submitted"] <= planned and
                            row["queries"] == row["successes"] + row["rejections"] and
                            (row["status"] == "failed" or row["queries"] == planned)):
                        raise ValueError(f"line {num} has inconsistent query counts")
                for field, value in diagnostics(row).items():
                    g[field] = max(g.get(field, 0), value) if field in GAUGES else g.get(field, 0) + value
            if row["status"] == "failed":
                g["failed"] += 1
                errors = {row["failure"], *row.get("errors", [])} - {None}
                g["errors"].update(f"{row['phase']} {err}" for err in errors)
                if row.get("recovery_error"):
                    g["errors"].add(f"recovery {row['recovery_error']}")
                continue
            if row["status"] != "complete" or row["elapsed_ns"] <= 0 or row.get("operations", 1) <= 0:
                raise ValueError(f"line {num} has invalid status or duration")
            if row.get("drained") is False or row.get("recovery") is False:
                raise ValueError(f"line {num} completed despite a failed drain or recovery check")
            g["samples"].append(dict(sample=index, **measurements(row, meta["cpu_tick_seconds"])))
            g["successes"] += row.get("successes", 0)
            g["rejections"] += row.get("rejections", 0)
    for g in groups.values():
        g["missing"] = meta["samples"] - len(g.pop("seen"))
        g["errors"] = ", ".join(sorted(g["errors"]))
        g["samples"].sort(key=lambda sample: sample["sample"])
        g["complete"] = len(g["samples"])
        for field in METRICS:
            values = [s[field] for s in g["samples"] if s.get(field) is not None]
            # Mixing measurable and sub-resolution CPU results biases medians upwards.
            if field in ("cpu_us_per_query", "driver_cpu_us_per_query") and len(values) < g["complete"]:
                values = []
            g[field] = round(median(values), 3) if values else None
    return meta, plan, list(groups.values())


def comparable(old, new):
    for field in ("suite", "host", "machine", "logical_cpus", "zig", "optimize", "samples",
                  "queries_per_client", "requested_inflight_per_client", "method_sha256", "cpu_tick_seconds"):
        if old[0][field] != new[0][field]:
            raise ValueError(f"incompatible {field}")
    if old[1] != new[1]:
        raise ValueError("different measurement plans")
    for left, right in zip(old[2], new[2]):
        for row in (left, right):
            if row["failed"] or row["missing"]:
                raise ValueError("cannot compare failed or incomplete runs")
        for field in (*DIMENSIONS, "successes", "rejections"):
            if left.get(field) != right.get(field):
                raise ValueError(f"{left['workload']} changed {field}")
        for a, b in zip(left["samples"], right["samples"]):
            for field in ("packet_hits", "response_hits", "request_rules", "response_rules", "forwarded", "secondary_queries"):
                if a.get(field) != b.get(field):
                    raise ValueError(f"{left['workload']} sample {a['sample']} changed {field}")
