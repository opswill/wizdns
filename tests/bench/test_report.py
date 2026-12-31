"""Offline regression cases for benchmark accounting, validation and comparisons."""
from collections import Counter
import csv
import io
import json
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from unittest.mock import patch

from report import compare, main, write_summary
from results import SCHEMA, comparable, measurements, cpu_cost, diagnostics, read_report


class Reports(unittest.TestCase):
    def setUp(self):
        temporary = TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.path = Path(temporary.name) / "sample.jsonl"
        self.meta = dict(schema=SCHEMA, suite="core", samples=2, cpu_tick_seconds=0.01, host="linux", machine="x86_64",
                         logical_cpus=8, zig="test", optimize="fast", queries_per_client=None,
                         requested_inflight_per_client=None, method_sha256="one")
        self.plan = dict(tasks=["lookup", "parse"], rules=[], network=[], warmup=100)
        self.rows = [dict(suite="core", module="wire", workload=task, sample=i, unit="lookup",
                          operations=100, elapsed_ns=1000 + i * 100, status="complete")
                     for task in self.plan["tasks"] for i in range(2)]

    def save(self, rows, name="sample.jsonl"):
        path = self.path.with_name(name)
        path.write_text("".join(json.dumps(r) + "\n" for r in
                                [{"metadata": self.meta}, {"plan": self.plan}, *rows]), encoding="utf-8")
        return path

    def test_output_conflicts_are_rejected_before_writing(self):
        self.path.write_text("original", encoding="utf-8")
        csv_path = self.path.with_name(self.path.name + ".summary.csv")
        client = self.path.with_name("client")
        for path in (client, csv_path):
            path.write_text("program", encoding="utf-8")
        for program in (self.path, csv_path):
            args = ["report.py", str(program), str(client), "fast", "test", "--output", str(self.path)]
            with patch("sys.argv", args), redirect_stderr(io.StringIO()), self.assertRaises(SystemExit) as exc:
                main()
            self.assertEqual(exc.exception.code, 2)
            self.assertEqual(self.path.read_text(encoding="utf-8"), "original")
            self.assertEqual(csv_path.read_text(encoding="utf-8"), "program")

    def test_summary_median_and_missing_case(self):
        with redirect_stdout(io.StringIO()):
            self.assertTrue(write_summary(self.save(self.rows)))
            self.assertFalse(write_summary(self.save(self.rows[:2])))
        with self.path.with_suffix(".jsonl.summary.csv").open(newline="", encoding="utf-8") as f:
            first, second = csv.DictReader(f)
        self.assertEqual(float(first["ns_per_op"]), 10.5)
        self.assertEqual(second["missing"], "2")
        self.assertEqual(second["ns_per_op"], "")

    def test_duplicate_unknown_and_out_of_range_samples(self):
        for patch in (dict(sample=0), dict(sample=-1), dict(sample=2), dict(workload="extra"), dict(unit="batch")):
            with self.subTest(patch=patch), self.assertRaises(ValueError):
                read_report(self.save([self.rows[0], {**self.rows[1], **patch}]))

    def test_failed_sample_excluded_and_accounted(self):
        self.rows[1].update(status="failed", failure="InvalidAnswer", phase="measured")
        group = read_report(self.save(self.rows))[2][0]
        self.assertEqual(group["failed"], 1)
        self.assertEqual(group["ns_per_op"], 10)
        self.assertIn("InvalidAnswer", group["errors"])

    def test_partial_network_run_cannot_claim_success(self):
        self.plan.update(tasks=[], network=[dict(suite="proxy", profile="direct", workload="forward",
                                               clients=1, queries_per_client=100)])
        self.meta.update(suite="proxy", samples=1, queries_per_client=100)
        row = dict(id=0, sample=0, queries=80, successes=79, rejections=1, elapsed_ns=1000,
                   details=dict(status="complete", submitted=90, upstream_queries=83))
        with self.assertRaises(ValueError):
            read_report(self.save([row]))
        row["details"].update(status="failed", phase="measured", failure="ConnectionClosed")
        group = read_report(self.save([row]))[2][0]
        self.assertEqual((group["unfinished"], group["failed_forwarded"]), (10, 83))
        self.assertIsNone(group["success_qps"])

    def test_pressure_queue_drops(self):
        def snapshot(drops):
            counters = Counter(ingress_queue_dropped=drops, result_queue_dropped=2)
            listener = dict(inflight=0, connections=dict(runtime=counters))
            return dict(listeners=dict(bench=listener), upstreams={})

        row = dict(status="failed", phase="measured", submitted=332, queries=298,
                   upstream_queries=0, before=snapshot(3), after=snapshot(37),
                   closed=snapshot(37), drained=True, recovery=True)
        counts = diagnostics(row)
        self.assertEqual((counts["unfinished"], counts["ingress_drops"], counts["result_drops"]), (34, 34, 0))
        self.assertEqual(counts["recovery_pass"], 1)

    def test_dual_cache_counts_and_per_sample_comparison(self):
        def snapshot(packet, response):
            return dict(server=Counter(), upstreams={}, rules=dict(evaluations=Counter()),
                        cache=dict(packet=dict(hits=packet), response=dict(hits=response)))

        row = dict(suite="proxy", profile="steady", queries=9, successes=9, rejections=0,
                   elapsed_ns=1, driver_cpu_ns=1, upstream_queries=0,
                   before=snapshot(1, 2), after=snapshot(5, 7))
        values = measurements(row, 0.01)
        self.assertEqual((values["packet_hits"], values["response_hits"], values["cache_hits"]), (4, 5, 9))
        old = read_report(self.save(self.rows))
        new = read_report(self.save(self.rows[::-1]))
        for report in (old, new):
            for sample in report[2][0]["samples"]:
                sample.update(values)
        comparable(old, new)
        for field in ("forwarded", "secondary_queries"):
            sample = new[2][0]["samples"][0]
            sample[field] = 1
            with self.assertRaisesRegex(ValueError, f"sample 0 changed {field}"):
                comparable(old, new)
            sample[field] = values[field]
        for sample, delta in zip(new[2][0]["samples"], (1, -1)):
            sample["packet_hits"] += delta
            sample["response_hits"] -= delta
        with self.assertRaisesRegex(ValueError, "sample 0 changed packet_hits"):
            comparable(old, new)

    def test_short_cpu_windows(self):
        self.assertIsNone(cpu_cost(0, 1, 0.01))
        self.assertIsNone(cpu_cost(0.04, 100, 0.01))
        self.assertEqual(cpu_cost(0.05, 100, 0.01), 500)

    def test_offline_comparison(self):
        before = self.save(self.rows)
        for row in self.rows:
            row["elapsed_ns"] *= 2
        output = io.StringIO()
        with redirect_stdout(output):
            compare(before, self.save(self.rows, "after.jsonl"))
        self.assertIn("+100.0%", output.getvalue())
        with patch("sys.argv", ["report.py", "compare", str(before), str(before)]), redirect_stdout(io.StringIO()):
            main()
        with self.assertRaises(ValueError):
            compare(before, self.save(self.rows[:2], "missing.jsonl"))
        self.meta.update(optimize="debug")
        with self.assertRaisesRegex(ValueError, "optimize"):
            compare(before, self.save(self.rows, "debug.jsonl"))


if __name__ == "__main__":
    unittest.main()
