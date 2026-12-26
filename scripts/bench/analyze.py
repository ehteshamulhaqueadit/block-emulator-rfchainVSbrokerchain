#!/usr/bin/env python3
"""Analyze BlockEmulator-X benchmark results.

Usage:
    python scripts/bench/analyze.py <path> [<path> ...] [--out analysis.json] [--csv summary.csv]

Each <path> may be:
  * a tag directory containing run_01/, run_02/, ... (as produced by cmd/benchrunner),
  * a single run directory containing exp/results/,
  * a results directory containing *_stats_brief_info.csv.

The script uses only the Python standard library.
"""

from __future__ import annotations

import argparse
import csv
import json
import math
import re
import sys
from collections import defaultdict
from datetime import datetime
from pathlib import Path

BROKER_BRIEF = "broker_stats_brief_info.csv"
BROKER_DETAIL = "broker_stats_detail_tx_info.csv"
RELAY_BRIEF = "relay_stats_brief_info.csv"
RELAY_DETAIL = "relay_stats_detail_tx_info.csv"
NET_STATS = "network_stats.csv"
RF_SUMMARY = "rf_chain_summary.csv"
RF_BROKERS = "rf_broker_state.csv"

FRACTION_RE = re.compile(r"(\.\d{6})\d+")


def parse_time(value: str) -> datetime | None:
    if not value:
        return None

    value = value.strip()
    if value.endswith("Z"):
        value = value[:-1] + "+00:00"

    value = FRACTION_RE.sub(r"\1", value)

    try:
        return datetime.fromisoformat(value)
    except ValueError:
        return None


def percentile(sorted_values: list[float], q: float) -> float:
    if not sorted_values:
        return 0.0
    if len(sorted_values) == 1:
        return sorted_values[0]

    pos = (len(sorted_values) - 1) * q
    lo = int(math.floor(pos))
    hi = int(math.ceil(pos))
    if lo == hi:
        return sorted_values[lo]

    frac = pos - lo
    return sorted_values[lo] * (1.0 - frac) + sorted_values[hi] * frac


def latency_stats(latencies: list[float]) -> dict[str, float]:
    if not latencies:
        return {
            "count": 0,
            "avg_s": 0.0,
            "p50_s": 0.0,
            "p95_s": 0.0,
            "p99_s": 0.0,
            "max_s": 0.0,
        }

    values = sorted(latencies)
    return {
        "count": len(values),
        "avg_s": sum(values) / len(values),
        "p50_s": percentile(values, 0.50),
        "p95_s": percentile(values, 0.95),
        "p99_s": percentile(values, 0.99),
        "max_s": values[-1],
    }


def read_rows(path: Path) -> list[dict[str, str]]:
    with path.open(newline="", encoding="utf-8-sig") as f:
        return list(csv.DictReader(f))


def parse_int(value: str | None, default: int = 0) -> int:
    if not value:
        return default
    try:
        return int(float(value))
    except ValueError:
        return default


def parse_float(value: str | None, default: float = 0.0) -> float:
    if not value:
        return default
    try:
        return float(value)
    except ValueError:
        return default


def discover_results_dirs(paths: list[Path]) -> list[Path]:
    found: list[Path] = []
    seen: set[Path] = set()

    def add(p: Path) -> None:
        rp = p.resolve()
        if rp not in seen:
            seen.add(rp)
            found.append(rp)

    for raw in paths:
        p = raw.resolve()
        if p.is_file() and p.name in (BROKER_BRIEF, RELAY_BRIEF):
            add(p.parent)
            continue

        if not p.exists():
            print(f"warning: path does not exist: {raw}", file=sys.stderr)
            continue

        if p.is_dir():
            if (p / BROKER_BRIEF).is_file() or (p / RELAY_BRIEF).is_file():
                add(p)
                continue

            for pattern in (BROKER_BRIEF, RELAY_BRIEF):
                for match in sorted(p.rglob(pattern)):
                    add(match.parent)

    return found


def read_run_meta(results_dir: Path) -> dict:
    # results_dir is normally <run>/exp/results
    candidates = [
        results_dir.parent.parent / "run_meta.json",
        results_dir.parent / "run_meta.json",
    ]
    for candidate in candidates:
        if candidate.is_file():
            try:
                with candidate.open(encoding="utf-8") as f:
                    return json.load(f)
            except (OSError, json.JSONDecodeError):
                pass
    return {}


def read_tx_number_from_config(results_dir: Path) -> int | None:
    candidates = [
        results_dir.parent.parent / "config.yaml",
        results_dir.parent.parent.parent / "config.yaml",
    ]
    for candidate in candidates:
        if not candidate.is_file():
            continue
        try:
            text = candidate.read_text(encoding="utf-8")
        except OSError:
            continue
        m = re.search(r"^\s*tx_number:\s*(\d+)", text, flags=re.MULTILINE)
        if m:
            return int(m.group(1))
    return None


def analyze_broker(results_dir: Path) -> dict:
    brief = read_rows(results_dir / BROKER_BRIEF)

    inner_cnt = 0
    b1_cnt = 0
    b2_cnt = 0
    fallback_cnt = 0
    compensation_cnt = 0
    rollback_cnt = 0
    starts: list[datetime] = []
    ends: list[datetime] = []

    for row in brief:
        inner_cnt += parse_int(row.get("Inner-shard tx # in this epoch"))
        b1_cnt += parse_int(row.get("Broker1 tx # in this epoch"))
        b2_cnt += parse_int(row.get("Broker2 tx # in this epoch"))
        fallback_cnt += parse_int(row.get("Fallback-to-relay tx # in this epoch"))
        compensation_cnt += parse_int(row.get("Compensation tx # in this epoch"))
        rollback_cnt += parse_int(row.get("Rollback tx # in this epoch"))

        start = parse_time(row.get("Epoch start time", ""))
        end = parse_time(row.get("Epoch end time", ""))
        if start is not None:
            starts.append(start)
        if end is not None:
            ends.append(end)

    # Without proofs, broker1 and broker2 are the two halves of each cross-shard tx.
    # With proofs enabled, a resolved malicious original has a committed broker1 but no
    # committed broker2; RF compensation completes it while an MM rollback resolves it
    # as failed. Avoid counting those originals twice.
    if compensation_cnt > 0 or rollback_cnt > 0:
        completed_cross_cnt = b2_cnt + compensation_cnt
    else:
        completed_cross_cnt = (b1_cnt + b2_cnt) / 2.0

    total_cnt = inner_cnt + completed_cross_cnt + fallback_cnt
    resolved_cnt = total_cnt + rollback_cnt
    cross_original_cnt = completed_cross_cnt + rollback_cnt + fallback_cnt

    duration_s = 0.0
    if starts and ends:
        duration_s = (max(ends) - min(starts)).total_seconds()

    latencies_by_mech: dict[str, list[float]] = defaultdict(list)
    detail_path = results_dir / BROKER_DETAIL
    if detail_path.is_file():
        for row in read_rows(detail_path):
            create_t = parse_time(row.get("Tx create time", ""))
            commit_t = parse_time(row.get("Tx finally commit time", ""))
            if create_t is None or commit_t is None:
                continue
            latency = (commit_t - create_t).total_seconds()
            mech = row.get("Mechanism") or "Unknown"
            latencies_by_mech[mech].append(latency)

    # Rollback rows are resolved-but-failed originals; keep them in per-mechanism
    # latency stats and resolved latency, but exclude them from completed-transaction
    # latency. Resolved latency is the paper-comparable confirmation latency for all
    # originals (including compensation and rollback resolutions).
    completed_latencies = [
        v
        for mech, values in sorted(latencies_by_mech.items())
        if mech != "MMRollback"
        for v in values
    ]
    resolved_latencies = [
        v for values in latencies_by_mech.values() for v in values
    ]
    overall_lat = latency_stats(completed_latencies)
    resolved_lat = latency_stats(resolved_latencies)

    meta = read_run_meta(results_dir)
    injected = None
    if isinstance(meta.get("params"), dict):
        injected = meta["params"].get("tx_number")
    if injected is None:
        injected = read_tx_number_from_config(results_dir)

    return {
        "stats_type": "broker",
        "epochs": len(brief),
        "duration_s": duration_s,
        "injected_txs": injected,
        "completed_txs": total_cnt,
        "resolved_txs": resolved_cnt,
        "completion_ratio": (total_cnt / injected) if injected else 0.0,
        "resolved_ratio": (resolved_cnt / injected) if injected else 0.0,
        "inner_txs": inner_cnt,
        "broker1_txs": b1_cnt,
        "broker2_txs": b2_cnt,
        "compensation_txs": compensation_cnt,
        "rollback_txs": rollback_cnt,
        "cross_shard_original_txs": cross_original_cnt,
        "fallback_txs": fallback_cnt,
        "ctx_ratio": (cross_original_cnt / resolved_cnt) if resolved_cnt else 0.0,
        "throughput_tps": (total_cnt / duration_s) if duration_s > 0 else 0.0,
        "throughput_resolved_tps": (resolved_cnt / duration_s) if duration_s > 0 else 0.0,
        "latency": overall_lat,
        "latency_resolved": resolved_lat,
        "latency_by_mechanism": {
            mech: latency_stats(values) for mech, values in sorted(latencies_by_mech.items())
        },
    }


def analyze_relay(results_dir: Path) -> dict:
    brief = read_rows(results_dir / RELAY_BRIEF)

    inner_cnt = 0
    relay1_cnt = 0
    relay2_cnt = 0
    starts: list[datetime] = []
    ends: list[datetime] = []

    for row in brief:
        inner_cnt += parse_int(row.get("Inner-shard tx # in this epoch"))
        relay1_cnt += parse_int(row.get("Relay1 tx # in this epoch"))
        relay2_cnt += parse_int(row.get("Relay2 tx # in this epoch"))

        start = parse_time(row.get("Epoch start time", ""))
        end = parse_time(row.get("Epoch end time", ""))
        if start is not None:
            starts.append(start)
        if end is not None:
            ends.append(end)

    ctx_cnt = (relay1_cnt + relay2_cnt) / 2.0
    total_cnt = inner_cnt + ctx_cnt

    duration_s = 0.0
    if starts and ends:
        duration_s = (max(ends) - min(starts)).total_seconds()

    latencies_by_type: dict[str, list[float]] = defaultdict(list)
    detail_path = results_dir / RELAY_DETAIL
    if detail_path.is_file():
        for row in read_rows(detail_path):
            create_t = parse_time(row.get("Tx create time", ""))
            commit_t = parse_time(row.get("Tx finally commit time", ""))
            if create_t is None or commit_t is None:
                continue
            latency = (commit_t - create_t).total_seconds()
            kind = "cross_shard" if row.get("Is cross-shard tx or not", "").lower() == "true" else "inner_shard"
            latencies_by_type[kind].append(latency)

    all_latencies = [v for values in latencies_by_type.values() for v in values]
    overall_lat = latency_stats(all_latencies)

    meta = read_run_meta(results_dir)
    injected = None
    if isinstance(meta.get("params"), dict):
        injected = meta["params"].get("tx_number")
    if injected is None:
        injected = read_tx_number_from_config(results_dir)

    return {
        "stats_type": "relay",
        "epochs": len(brief),
        "duration_s": duration_s,
        "injected_txs": injected,
        "completed_txs": total_cnt,
        "completion_ratio": (total_cnt / injected) if injected else 0.0,
        "inner_txs": inner_cnt,
        "relay1_txs": relay1_cnt,
        "relay2_txs": relay2_cnt,
        "ctx_ratio": (ctx_cnt / total_cnt) if total_cnt else 0.0,
        "throughput_tps": (total_cnt / duration_s) if duration_s > 0 else 0.0,
        "throughput_resolved_tps": (total_cnt / duration_s) if duration_s > 0 else 0.0,
        "latency": overall_lat,
        "latency_resolved": overall_lat,
        "latency_by_type": {
            kind: latency_stats(values) for kind, values in sorted(latencies_by_type.items())
        },
    }


def analyze_network(results_dir: Path) -> dict:
    path = results_dir / NET_STATS
    if not path.is_file():
        return {
            "network_sent_bytes": 0,
            "network_recv_bytes": 0,
            "network_sent_msgs": 0,
            "network_recv_msgs": 0,
            "network_bytes_per_tx": 0.0,
        }

    rows = read_rows(path)
    sent_bytes = sum(parse_int(row.get("SentBytes")) for row in rows)
    recv_bytes = sum(parse_int(row.get("RecvBytes")) for row in rows)
    sent_msgs = sum(parse_int(row.get("SentMsgs")) for row in rows)
    recv_msgs = sum(parse_int(row.get("RecvMsgs")) for row in rows)

    return {
        "network_sent_bytes": sent_bytes,
        "network_recv_bytes": recv_bytes,
        "network_sent_msgs": sent_msgs,
        "network_recv_msgs": recv_msgs,
        "network_nodes_reported": len(rows),
    }


def analyze_rf_resolution(results_dir: Path) -> dict:
    path = results_dir / RF_SUMMARY
    if not path.is_file():
        return {}

    rows = read_rows(path)
    if not rows:
        return {}

    row = rows[0]
    metrics = {
        "rf_mode": row.get("Mode", ""),
        "rf_consensus": row.get("ConsensusType", ""),
        "rf_malicious_broker_ratio": parse_float(row.get("MaliciousBrokerRatio")),
        "rf_malicious_behavior": row.get("MaliciousBehavior", ""),
        "rf_malicious_brokers": parse_int(row.get("MaliciousBrokers")),
        "rf_proofs": parse_int(row.get("TotalProofs")),
        "rf_mismatch_proofs": parse_int(row.get("MismatchProofs")),
        "rf_timeout_proofs": parse_int(row.get("TimeoutProofs")),
        "rf_compensations": parse_int(row.get("CompensationTxs")),
        "rf_rollbacks": parse_int(row.get("RollbackTxs")),
        "rf_total_compensated_value": parse_int(row.get("TotalCompensatedValue")),
        "rf_pending_txs": parse_int(row.get("PendingTxs")),
        "rf_excluded_brokers": parse_int(row.get("ExcludedBrokers")),
        "rf_epoch": parse_int(row.get("Epoch")),
    }

    broker_path = results_dir / RF_BROKERS
    if broker_path.is_file():
        metrics["rf_broker_state_rows"] = len(read_rows(broker_path))

    return metrics


def analyze_one(results_dir: Path) -> dict:
    meta = read_run_meta(results_dir)

    if (results_dir / BROKER_BRIEF).is_file():
        metrics = analyze_broker(results_dir)
    elif (results_dir / RELAY_BRIEF).is_file():
        metrics = analyze_relay(results_dir)
    else:
        raise FileNotFoundError(f"no stats brief csv found in {results_dir}")

    metrics.update(analyze_rf_resolution(results_dir))
    metrics.update(analyze_network(results_dir))
    completed = metrics.get("completed_txs", 0)
    if completed and metrics.get("network_sent_bytes"):
        metrics["network_bytes_per_tx"] = metrics["network_sent_bytes"] / completed
    else:
        metrics["network_bytes_per_tx"] = 0.0

    metrics["results_dir"] = str(results_dir)
    metrics["tag"] = meta.get("tag", "")
    metrics["params"] = meta.get("params", {})
    metrics["run_wall_time_s"] = meta.get("duration_seconds", 0.0)
    metrics["timed_out"] = meta.get("timed_out", False)
    metrics["supervisor_exit_code"] = meta.get("supervisor_exit_code", 0)
    metrics["run_meta"] = meta
    return metrics


def group_key(metrics: dict) -> str:
    return json.dumps(
        {"tag": metrics.get("tag", ""), "params": metrics.get("params", {})},
        sort_keys=True,
    )


NUMERIC_AGG_KEYS = [
    "completed_txs",
    "resolved_txs",
    "completion_ratio",
    "resolved_ratio",
    "compensation_txs",
    "rollback_txs",
    "ctx_ratio",
    "throughput_tps",
    "throughput_resolved_tps",
    "network_sent_bytes",
    "network_recv_bytes",
    "network_sent_msgs",
    "network_bytes_per_tx",
    "run_wall_time_s",
    "rf_proofs",
    "rf_mismatch_proofs",
    "rf_timeout_proofs",
    "rf_compensations",
    "rf_rollbacks",
    "rf_total_compensated_value",
    "rf_pending_txs",
    "rf_excluded_brokers",
]


def aggregate(metrics_list: list[dict]) -> dict:
    grouped: dict[str, list[dict]] = defaultdict(list)
    for m in metrics_list:
        grouped[group_key(m)].append(m)

    aggregates = []
    for key, group in grouped.items():
        agg = {
            "tag": group[0].get("tag", ""),
            "params": group[0].get("params", {}),
            "runs": len(group),
        }

        for k in NUMERIC_AGG_KEYS:
            values = [float(m.get(k, 0.0)) for m in group]
            mean = sum(values) / len(values)
            std = 0.0
            if len(values) > 1:
                var = sum((v - mean) ** 2 for v in values) / (len(values) - 1)
                std = math.sqrt(var)
            agg[f"{k}_mean"] = mean
            agg[f"{k}_std"] = std
            agg[f"{k}_min"] = min(values)
            agg[f"{k}_max"] = max(values)

        for prefix, lat_key in (("latency", "latency"), ("latency_resolved", "latency_resolved")):
            for path_key in ("avg_s", "p50_s", "p95_s", "p99_s", "max_s"):
                values = [float(m.get(lat_key, {}).get(path_key, 0.0)) for m in group]
                mean = sum(values) / len(values)
                std = 0.0
                if len(values) > 1:
                    var = sum((v - mean) ** 2 for v in values) / (len(values) - 1)
                    std = math.sqrt(var)
                agg[f"{prefix}_{path_key}_mean"] = mean
                agg[f"{prefix}_{path_key}_std"] = std

        aggregates.append(agg)

    return {"groups": aggregates}


def print_summary(metrics_list: list[dict], aggregates: dict) -> None:
    header = (
        f"{'results_dir':<44} {'type':<6} {'tx':>8} {'tps':>8} "
        f"{'avg_ms':>9} {'p95_ms':>9} {'res_ms':>9} {'ctx%':>6} {'KiB/tx':>8} "
        f"{'proof':>6} {'comp':>6} {'roll':>5}"
    )
    print(header)
    print("-" * len(header))

    for m in metrics_list:
        lat = m.get("latency", {})
        print(
            f"{m['results_dir'][-44:]:<44} {m['stats_type']:<6} "
            f"{m.get('completed_txs', 0):>8.0f} {m.get('throughput_tps', 0.0):>8.1f} "
            f"{lat.get('avg_s', 0.0) * 1000:>9.1f} {lat.get('p95_s', 0.0) * 1000:>9.1f} "
            f"{m.get('latency_resolved', {}).get('avg_s', 0.0) * 1000:>9.1f} "
            f"{m.get('ctx_ratio', 0.0) * 100:>6.1f} "
            f"{m.get('network_bytes_per_tx', 0.0) / 1024:>8.1f} "
            f"{m.get('rf_proofs', 0):>6.0f} {m.get('rf_compensations', 0):>6.0f} "
            f"{m.get('rf_rollbacks', 0):>5.0f}"
        )

    if len(aggregates.get("groups", [])) > 0:
        print()
        print("Aggregated (mean +/- std over repeats):")
        for agg in aggregates["groups"]:
            print(
                f"  tag={agg['tag']!r} runs={agg['runs']} "
                f"tps={agg['throughput_tps_mean']:.1f}+/-{agg['throughput_tps_std']:.1f} "
                f"avg_ms={agg['latency_avg_s_mean'] * 1000:.1f}+/-{agg['latency_avg_s_std'] * 1000:.1f} "
                f"p95_ms={agg['latency_p95_s_mean'] * 1000:.1f}+/-{agg['latency_p95_s_std'] * 1000:.1f} "
                f"ctx_ratio={agg['ctx_ratio_mean']:.3f} "
                f"bytes_per_tx={agg['network_bytes_per_tx_mean']:.1f}"
            )


def write_csv(path: Path, metrics_list: list[dict]) -> None:
    keys = [
        "tag",
        "stats_type",
        "completed_txs",
        "resolved_txs",
        "injected_txs",
        "completion_ratio",
        "resolved_ratio",
        "compensation_txs",
        "rollback_txs",
        "throughput_tps",
        "ctx_ratio",
        "latency_avg_s",
        "latency_p50_s",
        "latency_p95_s",
        "latency_p99_s",
        "latency_resolved_avg_s",
        "latency_resolved_p50_s",
        "latency_resolved_p95_s",
        "latency_resolved_p99_s",
        "throughput_resolved_tps",
        "rf_mode",
        "rf_proofs",
        "rf_mismatch_proofs",
        "rf_timeout_proofs",
        "rf_compensations",
        "rf_rollbacks",
        "rf_total_compensated_value",
        "rf_pending_txs",
        "rf_excluded_brokers",
        "network_sent_bytes",
        "network_recv_bytes",
        "network_bytes_per_tx",
        "results_dir",
    ]

    with path.open("w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=keys)
        writer.writeheader()
        for m in metrics_list:
            row = {k: m.get(k, "") for k in keys}
            lat = m.get("latency", {})
            row["latency_avg_s"] = lat.get("avg_s", 0.0)
            row["latency_p50_s"] = lat.get("p50_s", 0.0)
            row["latency_p95_s"] = lat.get("p95_s", 0.0)
            row["latency_p99_s"] = lat.get("p99_s", 0.0)
            rlat = m.get("latency_resolved", {})
            row["latency_resolved_avg_s"] = rlat.get("avg_s", 0.0)
            row["latency_resolved_p50_s"] = rlat.get("p50_s", 0.0)
            row["latency_resolved_p95_s"] = rlat.get("p95_s", 0.0)
            row["latency_resolved_p99_s"] = rlat.get("p99_s", 0.0)
            writer.writerow(row)


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(description="Analyze BlockEmulator-X benchmark results")
    parser.add_argument("paths", nargs="+", help="run/tag/results directories")
    parser.add_argument("--out", help="write JSON analysis to this path")
    parser.add_argument("--csv", help="write per-run CSV summary to this path")
    args = parser.parse_args(argv)

    results_dirs = discover_results_dirs([Path(p) for p in args.paths])
    if not results_dirs:
        print("no benchmark results found", file=sys.stderr)
        return 1

    metrics_list = []
    for results_dir in results_dirs:
        try:
            metrics_list.append(analyze_one(results_dir))
        except Exception as exc:  # noqa: BLE001
            print(f"warning: failed to analyze {results_dir}: {exc}", file=sys.stderr)

    if not metrics_list:
        print("no analyzable benchmark results found", file=sys.stderr)
        return 1

    aggregates = aggregate(metrics_list)
    print_summary(metrics_list, aggregates)

    if args.out:
        out_path = Path(args.out)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        with out_path.open("w", encoding="utf-8") as f:
            json.dump({"runs": metrics_list, **aggregates}, f, indent=2)
        print(f"wrote JSON analysis to {out_path}")

    if args.csv:
        csv_path = Path(args.csv)
        csv_path.parent.mkdir(parents=True, exist_ok=True)
        write_csv(csv_path, metrics_list)
        print(f"wrote CSV summary to {csv_path}")

    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
