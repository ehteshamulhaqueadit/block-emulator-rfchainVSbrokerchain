#!/usr/bin/env python3
"""Unit tests for scripts/bench/analyze.py."""

from __future__ import annotations

import json
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import analyze  # noqa: E402

BRIEF_HEADER = (
    "EpochID,Total tx # in this epoch,Inner-shard tx # in this epoch,"
    "Broker1 tx # in this epoch,Broker2 tx # in this epoch,"
    "Fallback-to-relay tx # in this epoch,Epoch start time,Epoch end time,"
    "Compensation tx # in this epoch,Rollback tx # in this epoch\n"
)
DETAIL_HEADER = "OriginalHash,Mechanism,Tx create time,Tx finally commit time\n"
NET_HEADER = "NodeID,SentBytes,RecvBytes,SentMsgs,RecvMsgs\n"


def make_run(root: Path, tag: str, brief: str, detail: str) -> Path:
    run = root / tag / "run_01"
    results = run / "exp" / "results"
    results.mkdir(parents=True)
    (results / analyze.BROKER_BRIEF).write_text(BRIEF_HEADER + brief, encoding="utf-8")
    (results / analyze.BROKER_DETAIL).write_text(DETAIL_HEADER + detail, encoding="utf-8")
    (results / analyze.NET_STATS).write_text(
        NET_HEADER + "0,1000,1000,10,10\n", encoding="utf-8"
    )
    (run / "run_meta.json").write_text(
        json.dumps({"tag": tag, "params": {"tx_number": 2}, "duration_seconds": 10.0}),
        encoding="utf-8",
    )
    return results


class AnalyzeTests(unittest.TestCase):
    def test_rf_compensation_counts_as_completed_and_resolved_latency(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            results = make_run(
                Path(tmp),
                "rf",
                "0,2,0,2,1,0,2026-01-01T00:00:00Z,2026-01-01T00:00:10Z,1,0\n",
                "\n".join(
                    [
                        "h1,Broker,2026-01-01T00:00:00Z,2026-01-01T00:00:02Z",
                        "h2,RFCompensation,2026-01-01T00:00:00Z,2026-01-01T00:00:05Z",
                    ]
                )
                + "\n",
            )
            metrics = analyze.analyze_one(results)
            self.assertEqual(metrics["completed_txs"], 2)
            self.assertEqual(metrics["resolved_txs"], 2)
            self.assertEqual(metrics["cross_shard_original_txs"], 2)
            self.assertAlmostEqual(metrics["latency"]["avg_s"], 3.5)
            self.assertAlmostEqual(metrics["latency_resolved"]["avg_s"], 3.5)

    def test_mm_rollback_resolved_but_not_completed(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            results = make_run(
                Path(tmp),
                "mm",
                "0,2,0,2,1,0,2026-01-01T00:00:00Z,2026-01-01T00:00:10Z,0,1\n",
                "\n".join(
                    [
                        "h1,Broker,2026-01-01T00:00:00Z,2026-01-01T00:00:02Z",
                        "h2,MMRollback,2026-01-01T00:00:00Z,2026-01-01T00:00:06Z",
                    ]
                )
                + "\n",
            )
            metrics = analyze.analyze_one(results)
            self.assertEqual(metrics["completed_txs"], 1)
            self.assertEqual(metrics["resolved_txs"], 2)
            self.assertEqual(metrics["completion_ratio"], 0.5)
            self.assertEqual(metrics["resolved_ratio"], 1.0)
            self.assertAlmostEqual(metrics["latency"]["avg_s"], 2.0)
            self.assertAlmostEqual(metrics["latency_resolved"]["avg_s"], 4.0)
            self.assertAlmostEqual(metrics["throughput_resolved_tps"], 0.2)

    def test_latency_percentile_interpolates(self) -> None:
        stats = analyze.latency_stats([1.0, 2.0, 3.0, 4.0])
        self.assertAlmostEqual(stats["p50_s"], 2.5)
        self.assertAlmostEqual(stats["avg_s"], 2.5)


if __name__ == "__main__":
    unittest.main()
