"""Tests for the one-command scaling benchmark."""

from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path
from xml.etree import ElementTree

import run_scaling as scaling
from test_analyze import make_run


class ScalingTests(unittest.TestCase):
    def test_default_matrix(self) -> None:
        args = scaling.parse_args([])
        cases = scaling.cases_for(args)
        self.assertEqual(len(cases), 36)
        self.assertEqual(len({case.tag for case in cases}), 36)
        for protocol in scaling.PAPER_MODES:
            with self.subTest(protocol=protocol):
                shards = [c for c in cases if c.sweep == "shards" and c.protocol == protocol]
                brokers = [c for c in cases if c.sweep == "brokers" and c.protocol == protocol]
                self.assertEqual([c.shards for c in shards], [2, 4, 6, 8, 10, 12, 14, 16])
                self.assertTrue(all(c.brokers == 100 for c in shards))
                self.assertEqual([c.brokers for c in brokers], [10, 40, 70, 100])
                self.assertTrue(all(c.shards == 8 for c in brokers))
                self.assertTrue(all(c.malicious_ratio(args) == (0 if protocol.startswith("NM") else 0.5) for c in shards+brokers))
        self.assertEqual(len(scaling.cases_for(scaling.parse_args(["--include-clpa"]))), 72)
        self.assertEqual(len(scaling.cases_for(scaling.parse_args(["--sweep", "shards"]))), 24)
        honest = scaling.parse_args(["--profile", "honest"])
        self.assertEqual(len(scaling.cases_for(honest)), 24)
        self.assertEqual(honest.out, "exp/bench_scaling_network")
        self.assertEqual(args.out, "exp/bench_scaling_paper_network")
        self.assertEqual(args.network_bandwidth_bps, 5_000_000)
        self.assertEqual(args.network_latency_ms, 0)
        self.assertNotEqual(args.out, honest.out)

    def test_network_override_and_manifest(self) -> None:
        args = scaling.parse_args(["--network-bandwidth-bps", "1000000", "--network-latency-ms", "30"])
        params = scaling.expected_params(scaling.cases_for(args)[0], args)
        self.assertEqual(params["network_bandwidth_bps"], 1_000_000)
        self.assertEqual(params["network_latency_ms"], 30)
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp)
            scaling.prepare_base_config(out, args)
            manifest = json.loads((out / "experiment_manifest.json").read_text(encoding="utf-8"))
            self.assertTrue(manifest["network_bandwidth_enforced"])
            self.assertEqual(manifest["network_latency_ms"], 30)
            self.assertEqual(manifest["network_bandwidth_bps"], 1_000_000)

    def test_collect_verified_run_and_reject_incomplete(self) -> None:
        args = scaling.parse_args(["--tx-number", "2"])
        case = scaling.cases_for(args)[0]
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            results = make_run(root, case.tag,
                "0,2,0,2,2,0,2026-01-01T00:00:00Z,2026-01-01T00:00:10Z,0,0\n",
                "h1,Broker,2026-01-01T00:00:00Z,2026-01-01T00:00:02Z\n"
                "h2,Broker,2026-01-01T00:00:00Z,2026-01-01T00:00:04Z\n")
            meta = results.parent.parent / "run_meta.json"
            valid = {"tag": case.tag, "repeat": 1, "timed_out": False, "supervisor_exit_code": 0,
                     "params": scaling.expected_params(case, args)}
            meta.write_text(json.dumps(valid), encoding="utf-8")
            row = scaling.collect_run(root, case, args, 1)
            self.assertEqual(row["status"], "ok", row["error"])
            self.assertAlmostEqual(row["throughput_tps"], 0.2)
            self.assertAlmostEqual(row["latency_avg_ms"], 3000)
            self.assertAlmostEqual(row["throughput_active_tps"], 0.5)
            detail = results / scaling.analyze.BROKER_DETAIL
            original = detail.read_text(encoding="utf-8")
            detail.write_text(original.replace("h2,Broker", "h1,Broker"), encoding="utf-8")
            self.assertEqual(scaling.collect_run(root, case, args, 1)["status"], "failed")
            detail.write_text(original, encoding="utf-8")
            valid["timed_out"] = True
            meta.write_text(json.dumps(valid), encoding="utf-8")
            self.assertEqual(scaling.collect_run(root, case, args, 1)["status"], "failed")
            valid["timed_out"] = False
            valid["params"]["shards"] = 6
            meta.write_text(json.dumps(valid), encoding="utf-8")
            self.assertEqual(scaling.collect_run(root, case, args, 1)["status"], "failed")

    def test_malicious_modes_verify_compensation_and_rollback(self) -> None:
        args = scaling.parse_args(["--tx-number", "2"])
        cases = scaling.cases_for(args)
        for case in cases[1:3]:
            with self.subTest(mode=case.protocol), tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                comp, roll = (1, 0) if case.is_rf else (0, 1)
                mechanism = "RFCompensation" if case.is_rf else "MMRollback"
                results = make_run(root, case.tag,
                    f"0,2,0,2,1,0,2026-01-01T00:00:00Z,2026-01-01T00:00:10Z,{comp},{roll}\n",
                    "h1,Broker,2026-01-01T00:00:00Z,2026-01-01T00:00:02Z\n"
                    f"h2,{mechanism},2026-01-01T00:00:00Z,2026-01-01T00:00:06Z\n")
                meta = {"tag": case.tag, "repeat": 1, "timed_out": False, "supervisor_exit_code": 0,
                        "params": scaling.expected_params(case, args)}
                (results.parent.parent / "run_meta.json").write_text(json.dumps(meta), encoding="utf-8")
                rf_summary = results / scaling.analyze.RF_SUMMARY
                rf_summary.write_text(
                    "Mode,MaliciousBrokers,TotalProofs,MismatchProofs,TimeoutProofs,CompensationTxs,RollbackTxs,PendingTxs\n"
                    f"{'rf' if case.is_rf else 'mm'},50,1,1,0,{comp},{roll},0\n", encoding="utf-8")
                row = scaling.collect_run(root, case, args, 1)
                self.assertEqual(row["status"], "ok", row["error"])
                self.assertEqual(row["completed_txs"], 2 if case.is_rf else 1)
                self.assertEqual(row["latency_resolved_avg_s"], 4)
                self.assertEqual(row["observed_malicious_resolution_ratio"], 0.5)
                rf_summary.write_text(rf_summary.read_text().replace(",50,", ",0,"))
                self.assertEqual(scaling.collect_run(root, case, args, 1)["status"], "failed")

    def test_summary_and_charts(self) -> None:
        cases = scaling.cases_for(scaling.parse_args([]))
        good = {"status": "ok", **{m: 10.0 for m in scaling.METRICS}}
        good2 = {"status": "ok", **{m: 14.0 for m in scaling.METRICS}}
        summary = scaling.summarize(cases[0], [good, good2])
        self.assertEqual(summary["throughput_tps_mean"], 12)
        self.assertGreater(summary["throughput_tps_std"], 0)
        failed = scaling.summarize(cases[1], [good, {"status": "failed"}])
        self.assertIsNone(failed["throughput_tps_mean"])
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp)
            scaling.write_results(out, [good, good2], [summary, failed])
            for name in ("throughput_vs_shards.svg", "latency_vs_shards.svg"):
                chart = out / name
                ElementTree.parse(chart)
                self.assertIn("Missing points", chart.read_text(encoding="utf-8"))
            self.assertIn("seconds/tx", (out / "latency_vs_shards.svg").read_text(encoding="utf-8"))
            self.assertTrue((out / "scaling_shards.csv").is_file())

    def test_trend_comparison_uses_verified_points_only(self) -> None:
        args = scaling.parse_args(["--shards", "2,8,16", "--brokers", "10,100"])
        cases = [c for c in scaling.cases_for(args) if c.sweep == "shards" and c.protocol == "RF-Chain_Broker"]
        rows = []
        for c, tps, latency in zip(cases, [10, 40, 50], [10, 5, 2]):
            rows.append({"sweep": c.sweep, "protocol": c.protocol, "value": c.value, "status": "ok",
                         "throughput_tps_mean": tps, "latency_resolved_avg_s_mean": latency})
        trends = scaling.trend_report(cases, rows)
        self.assertTrue(all(r["direction_matches"] == "true" for r in trends))
        self.assertEqual(trends[0]["growth_slows_after_8"], "true")
        self.assertTrue(all(r["status"] == "incomplete" for r in scaling.trend_report(cases, rows[:-1])))

    def test_dataset_manifest_prevents_incompatible_resume(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp)
            dataset = out / "trace.csv"
            dataset.write_text(",".join(f"column{i}" for i in range(13)) + "\n", encoding="utf-8")
            args = scaling.parse_args(["--dataset", str(dataset)])
            config = scaling.prepare_base_config(out, args)
            self.assertIn('tx_source_type: "csv_source"', config.read_text(encoding="utf-8"))
            manifest = json.loads((out / "experiment_manifest.json").read_text(encoding="utf-8"))
            self.assertEqual(manifest["workload"], "ethereum_csv")
            self.assertTrue(manifest["dataset_sha256"])
            args.resume = True
            scaling.prepare_base_config(out, args)
            dataset.write_text(dataset.read_text() + "changed\n", encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "settings or dataset changed"):
                scaling.prepare_base_config(out, args)


if __name__ == "__main__":
    unittest.main()
