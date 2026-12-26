#!/usr/bin/env python3
"""Reproduce the RF-Chain paper's Fig. 4 and Fig. 5 scaling experiment design."""

from __future__ import annotations

import argparse
import csv
import hashlib
import json
import math
import statistics
import subprocess
import sys
import socket
from dataclasses import dataclass
from pathlib import Path
from xml.sax.saxutils import escape

import analyze
from run_matrix import BASE_CONFIG, ROOT, ensure_binaries


PROTOCOLS = {
    "NM_BrokerChain": "static_broker", "MM_BrokerChain": "static_broker",
    "RF-Chain_Broker": "rf_broker", "NM_CLPA": "clpa_broker",
    "MM_CLPA": "clpa_broker", "RF-Chain_CLPA": "rf_clpa",
    "BrokerChain": "static_broker", "RF-Chain": "rf_broker",
}
PAPER_MODES = ("NM_BrokerChain", "MM_BrokerChain", "RF-Chain_Broker")
CLPA_MODES = ("NM_CLPA", "MM_CLPA", "RF-Chain_CLPA")
HONEST_MODES = ("BrokerChain", "RF-Chain")
COLORS = dict(zip(PROTOCOLS, ("#2563eb", "#64748b", "#d97706", "#7c9fdd", "#a3a3a3", "#ea580c", "#2563eb", "#ea580c")))
DEFAULT_SHARDS = "2,4,6,8,10,12,14,16"
DEFAULT_BROKERS = "10,40,70,100"


def positive(value: str) -> int:
    n = int(value)
    if n <= 0:
        raise argparse.ArgumentTypeError("must be positive")
    return n


def nonnegative(value: str) -> int:
    n = int(value)
    if n < 0:
        raise argparse.ArgumentTypeError("must be nonnegative")
    return n


def counts(value: str) -> list[int]:
    values = [positive(v.strip()) for v in value.split(",")]
    if len(set(values)) != len(values):
        raise argparse.ArgumentTypeError("counts must be unique")
    return values


def ratio(value: str) -> float:
    n = float(value)
    if not 0 <= n <= 1:
        raise argparse.ArgumentTypeError("must be between 0 and 1")
    return n


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--profile", choices=("paper", "honest"), default="paper", help="paper: NM/MM/RF comparison; honest: original benchmark")
    p.add_argument("--include-clpa", action="store_true", help="include all six paper modes rather than only the three BrokerChain modes")
    p.add_argument("--sweep", choices=("both", "shards", "brokers"), default="both")
    p.add_argument("--out")
    p.add_argument("--shards", type=counts)
    p.add_argument("--brokers", type=counts)
    p.add_argument("--fixed-brokers", type=positive, default=100)
    p.add_argument("--fixed-shards", type=positive)
    p.add_argument("--nodes", type=positive, default=4)
    p.add_argument("--repeat", type=positive, default=1)
    p.add_argument("--tx-number", type=positive, default=20000)
    p.add_argument("--dataset", type=Path, help="optional local Ethereum/XBlock-format CSV; default is seeded synthetic transfers")
    p.add_argument("--tx-injection-speed", type=positive, default=2000)
    p.add_argument("--block-interval", type=positive, default=5000, help="milliseconds")
    p.add_argument("--block-limit", type=positive, default=2000)
    p.add_argument("--network-bandwidth-bps", type=nonnegative, default=5_000_000,
                   help="bits/s per directed peer link; 0 means unlimited (paper: 5 Mbps)")
    p.add_argument("--network-latency-ms", type=nonnegative, default=0,
                   help="added one-way propagation delay in ms (not specified in paper)")
    p.add_argument("--epoch-duration", type=positive, default=50, help="seconds")
    p.add_argument("--proof-timeout-ms", type=positive, default=30000)
    p.add_argument("--initial-liquidity", type=positive, default=10000000,
                   help="RF per-broker initial liquidity; sized to avoid exhausting deposit at 7 brokers")
    p.add_argument("--malicious-broker-ratio", type=ratio, help="fraction of brokers malicious in MM and RF (paper default 0.5)")
    p.add_argument("--malicious-behavior", choices=("mixed", "drop", "value"), default="mixed")
    p.add_argument("--port-base", type=positive, default=32217)
    p.add_argument("--supervisor-port", type=positive, default=38800)
    p.add_argument("--tx-source-seed", type=int, default=42)
    p.add_argument("--broker-selection-seed", type=int, default=42)
    p.add_argument("--timeout", default="20m", help="per-run wall-clock limit (Go duration)")
    p.add_argument("--resume", action="store_true", help="reuse verified complete tags with matching parameters")
    p.add_argument("--dry-run", action="store_true", help="print planned runs without building or launching nodes")
    args = p.parse_args(argv)
    paper = args.profile == "paper"
    args.out = args.out or ("exp/bench_scaling_paper_network" if paper else "exp/bench_scaling_network")
    args.shards = args.shards or counts(DEFAULT_SHARDS if paper else "2,4,6,7,10,12,14,16")
    args.brokers = args.brokers or counts(DEFAULT_BROKERS if paper else "10,40,7,100")
    args.fixed_shards = args.fixed_shards or (8 if paper else 4)
    if args.malicious_broker_ratio is None:
        args.malicious_broker_ratio = 0.5 if paper else 0.0
    if paper and args.malicious_broker_ratio <= 0:
        p.error("paper profile requires a positive malicious broker ratio")
    if not paper and (args.include_clpa or args.malicious_broker_ratio != 0):
        p.error("honest profile runs the original two non-malicious modes")
    if min(args.shards + [args.fixed_shards]) < 2:
        p.error("shard counts must be at least 2 for cross-shard comparisons")
    if max(args.brokers + [args.fixed_brokers]) > 100:
        p.error("the bundled broker file contains 100 broker accounts")
    if paper and math.floor(min(args.brokers + [args.fixed_brokers])*args.malicious_broker_ratio + 0.5) == 0:
        p.error("malicious ratio rounds to zero brokers in at least one configuration")
    if args.nodes > 10 or max(args.shards + [args.fixed_shards]) > 65:
        p.error("requested topology exceeds the benchmark runner's non-overlapping port allocation")
    last_port = args.port_base + (max(args.shards + [args.fixed_shards])-1)*100 + (args.nodes-1)*10
    if last_port > 65535 or args.supervisor_port > 65535 or args.port_base <= args.supervisor_port <= last_port:
        p.error("port range is invalid or overlaps the supervisor port")
    if min(args.tx_source_seed, args.broker_selection_seed) < 0:
        p.error("seeds must be nonnegative")
    if args.dataset is not None:
        args.dataset = (ROOT / args.dataset).resolve()
        if not args.dataset.is_file():
            p.error(f"dataset does not exist: {args.dataset}")
        if args.profile == "honest":
            p.error("use the paper profile for dataset-based experiments")
    return args


@dataclass(frozen=True)
class Case:
    sweep: str
    protocol: str
    shards: int
    brokers: int

    @property
    def value(self) -> int:
        return self.shards if self.sweep == "shards" else self.brokers

    @property
    def tag(self) -> str:
        suffix = PROTOCOLS[self.protocol] if self.protocol in HONEST_MODES else self.protocol.lower().replace("-", "_")
        return f"{self.sweep}_{self.value:02d}_{suffix}"

    def malicious_ratio(self, args: argparse.Namespace) -> float:
        return 0.0 if self.protocol.startswith("NM_") or self.protocol in HONEST_MODES else args.malicious_broker_ratio

    @property
    def is_rf(self) -> bool:
        return PROTOCOLS[self.protocol].startswith("rf_")


def cases_for(args: argparse.Namespace) -> list[Case]:
    modes = HONEST_MODES if args.profile == "honest" else PAPER_MODES + (CLPA_MODES if args.include_clpa else ())
    return [
        Case(sweep, protocol, shards, brokers)
        for sweep, points in (
            ("shards", [(s, args.fixed_brokers) for s in args.shards]),
            ("brokers", [(args.fixed_shards, b) for b in args.brokers]),
        )
        if args.sweep in ("both", sweep)
        for shards, brokers in points
        for protocol in modes
    ]


def expected_params(case: Case, args: argparse.Namespace) -> dict:
    return {
        "shards": case.shards, "brokers": case.brokers,
        "nodes": args.nodes, "consensus": PROTOCOLS[case.protocol],
        "tx_number": args.tx_number, "tx_injection_speed": args.tx_injection_speed,
        "block_interval_ms": args.block_interval, "block_limit": args.block_limit,
        "network_bandwidth_bps": args.network_bandwidth_bps,
        "network_latency_ms": args.network_latency_ms,
        "epoch_duration": args.epoch_duration, "proof_timeout_ms": args.proof_timeout_ms,
        "initial_liquidity": args.initial_liquidity,
        "malicious_broker_ratio": case.malicious_ratio(args), "malicious_behavior": args.malicious_behavior,
        "tx_source_seed": args.tx_source_seed, "broker_selection_seed": args.broker_selection_seed,
        "enable_relay_fallback": False,
    }


def collect_run(out: Path, case: Case, args: argparse.Namespace, repeat: int) -> dict:
    run = out / case.tag / f"run_{repeat:02d}"
    row = {"sweep": case.sweep, "protocol": case.protocol, "value": case.value,
           "tag": case.tag, "repeat": repeat, **expected_params(case, args),
           "workload": "ethereum_csv" if args.dataset else "synthetic_random",
           "dataset": str(args.dataset) if args.dataset else "",
           "status": "failed", "error": "", "run_dir": str(run)}
    try:
        meta = json.loads((run / "run_meta.json").read_text(encoding="utf-8"))
        if meta.get("tag") != case.tag or meta.get("repeat") != args.repeat:
            raise ValueError("run metadata tag/repeat does not match")
        if meta.get("timed_out") is not False or meta.get("supervisor_exit_code") != 0:
            raise ValueError("supervisor failed or timed out")
        if any(meta.get("params", {}).get(k) != v for k, v in expected_params(case, args).items()):
            raise ValueError("run parameters do not match requested configuration")
        results = run / "exp" / "results"
        if not (results / analyze.BROKER_DETAIL).is_file():
            raise ValueError("missing transaction detail CSV")
        alpha = case.malicious_ratio(args)
        if (case.is_rf or alpha > 0) and not (results / analyze.RF_SUMMARY).is_file():
            raise ValueError("missing RF-Chain resolution summary")
        metrics = analyze.analyze_one(results)
        row.update({
            "completed_txs": metrics["completed_txs"], "resolved_txs": metrics["resolved_txs"],
            "completion_ratio": metrics["completion_ratio"], "resolved_ratio": metrics["resolved_ratio"],
            "throughput_tps": metrics["throughput_tps"], "latency_avg_ms": metrics["latency"]["avg_s"] * 1000,
            "latency_p95_ms": metrics["latency"]["p95_s"] * 1000,
            "throughput_resolved_tps": metrics["throughput_resolved_tps"],
            "latency_resolved_avg_ms": metrics["latency_resolved"]["avg_s"] * 1000,
            "latency_resolved_p95_ms": metrics["latency_resolved"]["p95_s"] * 1000,
            "latency_resolved_avg_s": metrics["latency_resolved"]["avg_s"],
            "duration_s": metrics["duration_s"], "rf_pending_txs": metrics.get("rf_pending_txs", 0),
            "rf_proofs": metrics.get("rf_proofs", 0), "rf_compensations": metrics.get("rf_compensations", 0),
            "rf_rollbacks": metrics.get("rf_rollbacks", 0),
            "rf_mismatch_proofs": metrics.get("rf_mismatch_proofs", 0),
            "rf_timeout_proofs": metrics.get("rf_timeout_proofs", 0),
            "rf_malicious_brokers": metrics.get("rf_malicious_brokers", 0),
            "rf_excluded_brokers": metrics.get("rf_excluded_brokers", 0),
            "cross_shard_original_txs": metrics.get("cross_shard_original_txs", 0),
            "observed_malicious_resolution_ratio": metrics.get("rf_proofs", 0) / max(1, metrics.get("cross_shard_original_txs", 0)),
        })
        detail = analyze.read_rows(results / analyze.BROKER_DETAIL)
        hashes = [r.get("OriginalHash") for r in detail]
        if (metrics["stats_type"] != "broker" or metrics["duration_s"] <= 0
                or metrics["resolved_txs"] != args.tx_number
                or metrics["latency_resolved"]["count"] != args.tx_number
                or metrics["latency"]["count"] != metrics["completed_txs"]
                or not all(hashes) or len(set(hashes)) != args.tx_number or len(hashes) != args.tx_number
                or metrics["completed_txs"] <= 0 or row["rf_pending_txs"] != 0):
            raise ValueError("incomplete or inconsistent transaction accounting; excluded from graphs")
        if (alpha == 0 or case.is_rf) and metrics["completed_txs"] != args.tx_number:
            raise ValueError("NM/RF run did not successfully complete every injected transaction")
        if alpha == 0 and row["rf_proofs"]:
            raise ValueError("unexpected malicious-broker proof in honest-broker run")
        if alpha > 0:
            expected_count = math.floor(alpha * case.brokers + 0.5)  # Go math.Round for positive counts
            if row["rf_malicious_brokers"] != expected_count or metrics.get("rf_mode") != ("rf" if case.is_rf else "mm"):
                raise ValueError("malicious-broker population or resolution mode does not match experiment")
            if row["rf_proofs"] <= 0:
                raise ValueError("no malicious-broker proofs observed; workload is not a valid attack comparison")
            resolutions = row["rf_compensations"] if case.is_rf else row["rf_rollbacks"]
            wrong_resolutions = row["rf_rollbacks"] if case.is_rf else row["rf_compensations"]
            committed_resolutions = metrics["compensation_txs"] if case.is_rf else metrics["rollback_txs"]
            if wrong_resolutions or resolutions != row["rf_proofs"] or committed_resolutions != resolutions:
                raise ValueError("malicious proof and committed resolution counts disagree")
        # Also retain an active-window rate to show the impact of idle start/stop
        # blocks on the emulator's original epoch-span throughput metric.
        starts = [analyze.parse_time(r.get("Tx create time", "")) for r in detail]
        ends = [analyze.parse_time(r.get("Tx finally commit time", "")) for r in detail]
        active = (max(ends) - min(starts)).total_seconds()
        if active <= 0:
            raise ValueError("invalid active transaction measurement window")
        row.update({"active_duration_s": active,
                    "throughput_active_tps": metrics["completed_txs"] / active,
                    "throughput_active_resolved_tps": metrics["resolved_txs"] / active})
        row["status"] = "ok"
    except (OSError, ValueError, KeyError, TypeError) as exc:
        row["error"] = str(exc)
    return row


METRICS = ("throughput_tps", "latency_avg_ms", "latency_p95_ms", "throughput_resolved_tps",
           "throughput_active_tps", "throughput_active_resolved_tps", "latency_resolved_avg_s",
           "latency_resolved_avg_ms", "latency_resolved_p95_ms", "completion_ratio", "resolved_ratio",
           "rf_proofs", "rf_compensations", "rf_rollbacks", "rf_timeout_proofs", "rf_mismatch_proofs",
           "rf_malicious_brokers", "rf_excluded_brokers", "observed_malicious_resolution_ratio")


def summarize(case: Case, rows: list[dict]) -> dict:
    good = [r for r in rows if r["status"] == "ok"]
    summary = {"sweep": case.sweep, "protocol": case.protocol, "value": case.value,
               "shards": case.shards, "brokers": case.brokers, "tag": case.tag,
               "network_bandwidth_bps": rows[0].get("network_bandwidth_bps") if rows else None,
               "network_latency_ms": rows[0].get("network_latency_ms") if rows else None,
               "malicious_broker_ratio": rows[0].get("malicious_broker_ratio", 0.0) if rows else None,
               "runs_ok": len(good), "runs_expected": len(rows),
               "status": "ok" if len(good) == len(rows) and rows else "failed"}
    for metric in METRICS:
        values = [r[metric] for r in good] if summary["status"] == "ok" else []
        summary[metric + "_mean"] = statistics.mean(values) if values else None
        summary[metric + "_std"] = statistics.stdev(values) if len(values) > 1 else (0.0 if values else None)
    return summary


def write_csv(path: Path, rows: list[dict]) -> None:
    fields = list(dict.fromkeys(key for row in rows for key in row))
    with path.open("w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=fields)
        writer.writeheader()
        writer.writerows(rows)


def write_chart(path: Path, summaries: list[dict], sweep: str, metric: str) -> None:
    """Draw paper-style grouped TPS bars or latency lines with error bars."""
    rows = [r for r in summaries if r["sweep"] == sweep]
    xs = sorted({r["value"] for r in rows})
    modes = [mode for mode in PROTOCOLS if any(r["protocol"] == mode for r in rows)]
    paper = any(mode in PAPER_MODES + CLPA_MODES for mode in modes)
    bars = paper and metric.startswith("throughput")
    key = metric + "_mean"
    std = metric + "_std"
    valid = [r for r in rows if r[key] is not None]
    maximum = max((r[key] + r[std] for r in valid), default=1.0)
    step_raw = max(maximum, 1.0) / 5
    magnitude = 10 ** math.floor(math.log10(step_raw))
    step = next(v * magnitude for v in (1, 2, 5, 10) if v * magnitude >= step_raw)
    ymax = math.ceil(max(maximum, 1.0) / step) * step
    left, right, top, bottom = 100, 845, 80, 470

    def x(v: int) -> float:
        if bars:
            return left + (right-left) * (xs.index(v)+0.5) / len(xs)
        return (left + right) / 2 if len(xs) == 1 else left + (right - left) * (v - xs[0]) / (xs[-1] - xs[0])

    def y(v: float) -> float:
        return bottom - (bottom - top) * v / ymax

    title = ("Throughput" if metric.startswith("throughput") else "Mean confirmation latency") + f" vs number of {sweep}"
    unit = "Completed transactions/s" if metric.startswith("throughput") else ("Mean latency (seconds/tx)" if metric.endswith("_s") else "Mean latency (ms)")
    subtitle = ("Fixed " + str(rows[0]["brokers"]) + " brokers" if sweep == "shards" else "Fixed " + str(rows[0]["shards"]) + " shards")
    if paper:
        alpha = max(r.get("malicious_broker_ratio") or 0 for r in rows)
        subtitle += f" | MM/RF malicious brokers: {alpha:g} ({alpha*100:g}%)"
    svg = ['<svg xmlns="http://www.w3.org/2000/svg" width="920" height="650" viewBox="0 0 920 650">',
           '<rect width="920" height="650" fill="white"/>',
           '<g font-family="Arial, sans-serif" font-size="14" fill="#172033">',
           f'<text x="460" y="32" text-anchor="middle" font-size="23" font-weight="bold">{escape(title)}</text>',
           f'<text x="460" y="55" text-anchor="middle" fill="#4b5563">{escape(subtitle)}</text>']
    for i in range(round(ymax / step) + 1):
        tick = i * step
        py = y(tick)
        svg.append(f'<path d="M{left},{py:.2f} H{right}" stroke="#e5e7eb"/><text x="{left-12}" y="{py+5:.2f}" text-anchor="end">{tick:g}</text>')
    svg.append(f'<path d="M{left},{top} V{bottom} H{right}" fill="none" stroke="#172033"/>')
    for v in xs:
        px = x(v)
        svg.append(f'<path d="M{px:.2f},{bottom} v6" stroke="#172033"/><text x="{px:.2f}" y="{bottom+25}" text-anchor="middle">{v}</text>')
    svg.extend([f'<text x="{(left+right)/2}" y="527" text-anchor="middle" font-size="16">Number of {sweep}</text>',
                f'<text x="25" y="{(top+bottom)/2}" transform="rotate(-90 25 {(top+bottom)/2})" text-anchor="middle" font-size="16">{unit}</text>'])
    for idx, protocol in enumerate(modes):
        color = COLORS[protocol]
        points = {r["value"]: r for r in rows if r["protocol"] == protocol}
        previous = None
        for v in xs:
            row = points.get(v)
            if row is None or row[key] is None:
                previous = None
                continue
            px, py = x(v), y(row[key])
            if bars:
                width = min(42.0, (right-left)/len(xs)*0.8/len(modes))
                px += (idx-(len(modes)-1)/2)*width
                svg.append(f'<rect x="{px-width*0.45:.2f}" y="{py:.2f}" width="{width*0.9:.2f}" height="{bottom-py:.2f}" fill="{color}"><title>{escape(protocol)}: {row[key]:.2f}</title></rect>')
            elif previous is not None:
                svg.append(f'<path d="M{previous[0]:.2f},{previous[1]:.2f} L{px:.2f},{py:.2f}" stroke="{color}" stroke-width="2.5" fill="none"/>')
            if row[std] > 0:
                hi, lo = y(row[key] + row[std]), y(max(0, row[key] - row[std]))
                svg.append(f'<path d="M{px:.2f},{hi:.2f} V{lo:.2f} M{px-4:.2f},{hi:.2f} h8 M{px-4:.2f},{lo:.2f} h8" stroke="{color}" fill="none"/>')
            if not bars:
                svg.append(f'<circle cx="{px:.2f}" cy="{py:.2f}" r="4.5" fill="{color}" stroke="white"><title>{escape(protocol)}: {row[key]:.2f}</title></circle>')
            previous = (px, py)
        columns = min(3, len(modes))
        lx = (920-columns*240)/2 + (idx % columns)*240
        ly = 554 + (idx // columns)*27
        svg.append(f'<path d="M{lx},{ly} h30" stroke="{color}" stroke-width="{10 if bars else 3}"/><text x="{lx+39}" y="{ly+5}">{escape(protocol)}</text>')
    if not valid:
        svg.append('<text x="465" y="270" text-anchor="middle" font-size="18">No valid runs</text>')
    elif len(valid) < len(rows):
        svg.append('<text x="460" y="625" text-anchor="middle" fill="#991b1b">Missing points indicate failed or incomplete runs.</text>')
    svg.append('</g></svg>')
    path.write_text("\n".join(svg), encoding="utf-8")


def write_results(out: Path, rows: list[dict], summaries: list[dict]) -> None:
    write_csv(out / "runs.csv", rows)
    write_csv(out / "summary.csv", summaries)
    (out / "results.json").write_text(json.dumps({"runs": rows, "summary": summaries}, indent=2), encoding="utf-8")
    for sweep in ("shards", "brokers"):
        subset = sorted((r for r in summaries if r["sweep"] == sweep), key=lambda r: (r["value"], r["protocol"]))
        if subset:
            write_csv(out / f"scaling_{sweep}.csv", subset)
            paper = any(r["protocol"] in PAPER_MODES + CLPA_MODES for r in subset)
            latency_metric = "latency_resolved_avg_s" if paper else "latency_avg_ms"
            for metric, name in (("throughput_tps", "throughput"), (latency_metric, "latency")):
                write_chart(out / f"{name}_vs_{sweep}.svg", summaries, sweep, metric)


def expected_trend(sweep: str, mode: str, metric: str) -> str:
    """Qualitative directions described/shown in Sections 7.2–7.3, Figs. 4–5."""
    if sweep == "shards":
        if mode.startswith("MM_"):
            return "decrease" if metric == "throughput_tps" else "increase"
        return "increase" if metric == "throughput_tps" else "decrease"
    if mode.startswith("MM_"):
        return "no_clear_direction"
    if metric == "throughput_tps":
        return "increase"
    return "decrease" if mode.startswith("RF-Chain_") else "no_clear_direction"


def trend_report(cases: list[Case], summaries: list[dict]) -> list[dict]:
    """Compare observed endpoint directions, without manufacturing paper data points."""
    result = []
    groups = {(c.sweep, c.protocol) for c in cases if c.protocol not in HONEST_MODES}
    for sweep, mode in sorted(groups):
        expected = sorted(c.value for c in cases if (c.sweep, c.protocol) == (sweep, mode))
        good = sorted((r for r in summaries if r["sweep"] == sweep and r["protocol"] == mode and r["status"] == "ok"), key=lambda r: r["value"])
        for metric in ("throughput_tps", "latency_resolved_avg_s"):
            direction = expected_trend(sweep, mode, metric)
            row = {"paper_figure": 4 if sweep == "shards" else 5, "sweep": sweep, "mode": mode,
                   "metric": metric, "expected_direction": direction, "points_expected": len(expected),
                   "points_verified": len(good), "status": "incomplete", "observed_direction": "",
                   "first_x": expected[0], "last_x": expected[-1], "first_value": None,
                   "last_value": None, "endpoint_change_pct": None, "direction_matches": "",
                   "slope_before_8": None, "slope_after_8": None, "growth_slows_after_8": ""}
            if [r["value"] for r in good] == expected and len(good) >= 2:
                first, last = (good[i][metric+"_mean"] for i in (0, -1))
                observed = "increase" if last > first else "decrease" if last < first else "unchanged"
                row.update({"status": "ok", "first_value": first, "last_value": last,
                            "endpoint_change_pct": (last-first)/first*100 if first else None,
                            "observed_direction": observed,
                            "direction_matches": "not_applicable" if direction == "no_clear_direction" else str(observed == direction).lower()})
                if sweep == "shards" and metric == "throughput_tps" and direction == "increase" and expected[0] < 8 < expected[-1] and 8 in expected:
                    middle = next(r[metric+"_mean"] for r in good if r["value"] == 8)
                    early = (middle-first)/(8-expected[0])
                    late = (last-middle)/(expected[-1]-8)
                    row.update({"slope_before_8": early, "slope_after_8": late,
                                "growth_slows_after_8": str(early > 0 and late < early).lower()})
            result.append(row)
    return result


def pairwise_report(summaries: list[dict]) -> list[dict]:
    """RF versus MM at each x; compare measured means, not paper claims."""
    lookup = {(r["sweep"], r["value"], r["protocol"]): r for r in summaries if r["status"] == "ok"}
    rows = []
    for key, rf in lookup.items():
        sweep, value, mode = key
        if mode not in ("RF-Chain_Broker", "RF-Chain_CLPA"):
            continue
        mm_mode = "MM_BrokerChain" if mode == "RF-Chain_Broker" else "MM_CLPA"
        mm = lookup.get((sweep, value, mm_mode))
        if not mm:
            continue
        nm_mode = "NM_BrokerChain" if mode == "RF-Chain_Broker" else "NM_CLPA"
        nm = lookup.get((sweep, value, nm_mode))
        rt, mt = rf["throughput_tps_mean"], mm["throughput_tps_mean"]
        rl, ml = rf["latency_resolved_avg_s_mean"], mm["latency_resolved_avg_s_mean"]
        rows.append({"sweep": sweep, "value": value, "rf_mode": mode, "mm_mode": mm_mode, "nm_mode": nm_mode,
                     "rf_tps": rt, "mm_tps": mt, "rf_latency_s": rl, "mm_latency_s": ml,
                     "rf_has_higher_tps": rt > mt, "rf_has_lower_latency": rl < ml,
                     "nm_tps": nm["throughput_tps_mean"] if nm else None,
                     "rf_tps_overhead_vs_nm_pct": (1-rt/nm["throughput_tps_mean"])*100 if nm and nm["throughput_tps_mean"] else None,
                     "rf_proofs_mean": rf["rf_proofs_mean"], "mm_proofs_mean": mm["rf_proofs_mean"]})
    return rows


def prepare_base_config(out: Path, args: argparse.Namespace) -> Path:
    """Record workload and exact selected config; optionally use the supplied CSV."""
    base = BASE_CONFIG.read_text(encoding="utf-8")
    digest = None
    if args.dataset:
        with args.dataset.open(newline="", encoding="utf-8-sig") as handle:
            if len(next(csv.reader(handle), [])) < 13:
                raise ValueError("CSV must use the emulator's XBlock-format transaction columns")
        with args.dataset.open("rb") as handle:
            digest = hashlib.file_digest(handle, "sha256").hexdigest()
        if 'tx_source_type: "random_source"' not in base or 'tx_source_file: ""' not in base:
            raise ValueError("base config transaction source changed; cannot safely override it")
        base = base.replace('tx_source_type: "random_source"', 'tx_source_type: "csv_source"')
        base = base.replace('tx_source_file: ""', 'tx_source_file: ' + json.dumps(args.dataset.as_posix()))
    manifest = {"profile": args.profile, "reference": "RF-Chain (2026), Figures 4 and 5",
                "workload": "ethereum_csv" if args.dataset else "synthetic_random",
                "dataset": str(args.dataset) if args.dataset else None, "dataset_sha256": digest,
                "base_config_sha256": hashlib.sha256(base.encode("utf-8")).hexdigest(),
                "paper_network_bandwidth_mbps": 5,
                "network_bandwidth_enforced": args.network_bandwidth_bps > 0,
                "network_model": "receiver-side per-directed-peer FIFO serialization and propagation (v1)",
                "network_bandwidth_bps": args.network_bandwidth_bps,
                "network_latency_ms": args.network_latency_ms,
                "parameters": {k: str(v) if isinstance(v, Path) else v for k, v in vars(args).items()
                               if k not in ("resume", "dry_run", "out", "timeout", "port_base", "supervisor_port")}}
    manifest_path = out / "experiment_manifest.json"
    if args.resume and manifest_path.exists():
        if json.loads(manifest_path.read_text(encoding="utf-8")) != manifest:
            raise ValueError("experiment settings or dataset changed; use a different --out directory")
    manifest_path.write_text(json.dumps(manifest, indent=2), encoding="utf-8")
    path = out / "base_config.yaml"
    path.write_text(base, encoding="utf-8")
    return path


def check_ports(args: argparse.Namespace) -> None:
    """Do not start a second competing cluster on the runner's listening ports."""
    ports = [args.supervisor_port] + [args.port_base + s*100 + n*10
                                      for s in range(max(args.shards + [args.fixed_shards]))
                                      for n in range(args.nodes)]
    for port in ports:
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
                sock.bind(("127.0.0.1", port))
        except OSError as exc:
            raise ValueError(f"port {port} is not available; finish the other benchmark first ({exc})") from exc


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    cases = cases_for(args)
    out = (ROOT / args.out).resolve()
    print(f"{len(cases)} configurations x {args.repeat} repeat(s) = {len(cases)*args.repeat} runs", flush=True)
    print(f"Network: {args.network_bandwidth_bps:,} bits/s per directed peer link (0 = unlimited), "
          f"{args.network_latency_ms} ms added one-way propagation delay", flush=True)
    if args.dry_run:
        for case in cases:
            alpha = case.malicious_ratio(args)
            print(f"{case.tag}: {case.protocol}, {case.shards} shards, {case.brokers} brokers, "
                  f"{args.nodes} nodes/shard, alpha={alpha:g}, malicious={math.floor(case.brokers*alpha + 0.5)}")
        return 0
    if out.exists() and any(out.iterdir()) and not args.resume:
        print(f"Output directory {out} is not empty. Use --resume or choose a new --out.", file=sys.stderr)
        return 1
    out.mkdir(parents=True, exist_ok=True)
    try:
        check_ports(args)
        base_config = prepare_base_config(out, args)
    except (OSError, ValueError) as exc:
        print(f"Cannot prepare workload: {exc}", file=sys.stderr)
        return 1
    suffix = ".exe" if sys.platform == "win32" else ""
    runner = out / "bin" / f"benchrunner{suffix}"
    # Build all three executables once; the Go runner creates isolated config/IP tables per tag.
    ensure_binaries(out)
    subprocess.run(["go", "build", "-o", str(runner), "./cmd/benchrunner"], cwd=ROOT, check=True)
    all_rows, summaries = [], []
    for i, case in enumerate(cases, 1):
        rows = [collect_run(out, case, args, r) for r in range(1, args.repeat+1)]
        if args.resume and all(r["status"] == "ok" for r in rows):
            print(f"[skip {i}/{len(cases)}] {case.tag}", flush=True)
        else:
            print(f"[run {i}/{len(cases)}] {case.tag}", flush=True)
            params = expected_params(case, args)
            cmd = [str(runner), "-base-config", str(base_config), "-out", str(out), "-tag", case.tag,
                   "-repeat", str(args.repeat), "-timeout", args.timeout, "-skip-build",
                   "-port-base", str(args.port_base), "-supervisor-port", str(args.supervisor_port)]
            for k, v in params.items():
                if k == "enable_relay_fallback":
                    continue
                flag = "block-interval" if k == "block_interval_ms" else k.replace("_", "-")
                cmd.extend(["-" + flag, str(v)])
            result = subprocess.run(cmd, cwd=ROOT)
            rows = [collect_run(out, case, args, r) for r in range(1, args.repeat+1)]
            if result.returncode:
                print(f"[fail] runner exited {result.returncode}; see {out / case.tag}", file=sys.stderr, flush=True)
        all_rows.extend(rows)
        summary = summarize(case, rows)
        summaries.append(summary)
        print(f"[{summary['status']}] {case.tag}: {summary['runs_ok']}/{args.repeat} verified run(s)", flush=True)
        write_results(out, all_rows, summaries)
        if args.profile == "paper":
            write_csv(out / "trend_comparison.csv", trend_report(cases, summaries))
            pairwise = pairwise_report(summaries)
            if pairwise:
                write_csv(out / "rf_vs_mm.csv", pairwise)
    failed = [s["tag"] for s in summaries if s["status"] != "ok"]
    print(f"Results: {out}", flush=True)
    if failed:
        print("Failed/incomplete configurations: " + ", ".join(failed) + ". See runs.csv; use --resume to retry.", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
