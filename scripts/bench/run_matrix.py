#!/usr/bin/env python3
"""Run the RF-Chain / BrokerChain comparison matrix and analyze the results.

The default matrix is a local 4x4 validation matrix covering the paper modes:
NM_BrokerChain, NM_CLPA, MM_BrokerChain, MM_CLPA, RF-Chain_Broker and
RF-Chain_CLPA across the paper's malicious-broker ratios (0.1, 0.3, 0.5, 0.7).

All runs share the same transaction/broker seeds and benchmark parameters so
that the only changing variable is the protocol mode and malicious ratio.

Usage:
    python scripts/bench/run_matrix.py --out exp/bench_matrix --repeat 3
"""

from __future__ import annotations

import argparse
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
BASE_CONFIG = ROOT / "scripts" / "bench" / "brokerchain_base.yaml"
BENCHRUNNER = ROOT / "cmd" / "benchrunner"


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", default="exp/bench_matrix", help="output directory for benchmark runs")
    parser.add_argument("--repeat", type=int, default=1, help="number of repeated runs per configuration")
    parser.add_argument("--alphas", default="0.1,0.3,0.5,0.7", help="comma-separated malicious broker ratios")
    parser.add_argument("--malicious-behavior", default="mixed", choices=["mixed", "drop", "value"])
    parser.add_argument("--shards", type=int, default=4)
    parser.add_argument("--nodes", type=int, default=4)
    parser.add_argument("--brokers", type=int, default=20)
    parser.add_argument("--tx-number", type=int, default=300)
    parser.add_argument("--tx-injection-speed", type=int, default=1000)
    parser.add_argument("--block-interval", type=int, default=1000, help="milliseconds")
    parser.add_argument("--epoch-duration", type=int, default=10, help="seconds")
    parser.add_argument("--proof-timeout-ms", type=int, default=3000)
    parser.add_argument("--tx-source-seed", type=int, default=42)
    parser.add_argument("--broker-selection-seed", type=int, default=42)
    parser.add_argument("--timeout", default="5m", help="per-run wall-clock timeout")
    parser.add_argument("--skip-existing", action="store_true", help="skip tags that already have complete runs")
    parser.add_argument("--no-analyze", action="store_true", help="do not run analyze.py at the end")
    parser.add_argument("--only", default="", help="comma-separated tag names to run (default: all)")
    return parser.parse_args()


def tags_for(args: argparse.Namespace) -> list[str]:
    alphas = [float(v) for v in args.alphas.split(",") if v.strip()]
    tags = ["nm_brokerchain", "nm_clpa"]
    for alpha in alphas:
        suffix = f"a{int(round(alpha * 100)):02d}"
        tags.extend(
            [
                f"mm_brokerchain_{suffix}",
                f"mm_clpa_{suffix}",
                f"rf_brokerchain_{suffix}",
                f"rf_clpa_{suffix}",
            ]
        )
    return tags


def tag_config(tag: str, args: argparse.Namespace) -> tuple[str, float]:
    if tag == "nm_brokerchain":
        return "static_broker", 0.0
    if tag == "nm_clpa":
        return "clpa_broker", 0.0

    family, suffix = tag.rsplit("_a", 1)
    alpha = int(suffix) / 100.0
    mapping = {
        "mm_brokerchain": "static_broker",
        "mm_clpa": "clpa_broker",
        "rf_brokerchain": "rf_broker",
        "rf_clpa": "rf_clpa",
    }
    if family not in mapping:
        raise ValueError(f"unknown tag family: {family}")
    return mapping[family], alpha


def existing_complete(out_dir: Path, tag: str, repeat: int) -> bool:
    for idx in range(1, repeat + 1):
        meta = out_dir / tag / f"run_{idx:02d}" / "run_meta.json"
        if not meta.is_file():
            return False
        try:
            text = meta.read_text(encoding="utf-8")
        except OSError:
            return False
        if '"timed_out": true' in text or '"supervisor_exit_code": 0' not in text:
            return False
    return True


def ensure_binaries(out_dir: Path) -> None:
    bin_dir = out_dir / "bin"
    bin_dir.mkdir(parents=True, exist_ok=True)
    suffix = ".exe" if sys.platform == "win32" else ""
    targets = [
        ("consensusnode", ROOT / "cmd" / "consensusnode"),
        ("supervisor", ROOT / "cmd" / "supervisor"),
    ]
    for name, pkg in targets:
        target = bin_dir / f"{name}{suffix}"
        subprocess.run(["go", "build", "-o", str(target), str(pkg)], cwd=ROOT, check=True)


def main(argv: list[str]) -> int:
    _ = argv
    args = parse_args()
    out_dir = (ROOT / args.out).resolve() if not Path(args.out).is_absolute() else Path(args.out)
    out_dir.mkdir(parents=True, exist_ok=True)

    all_tags = tags_for(args)
    only = {v.strip() for v in args.only.split(",") if v.strip()}
    selected_tags = [t for t in all_tags if not only or t in only]
    if not selected_tags:
        print("no matching tags selected", file=sys.stderr)
        return 1

    ensure_binaries(out_dir)
    failures: list[str] = []

    for tag in selected_tags:
        if args.skip_existing and existing_complete(out_dir, tag, args.repeat):
            print(f"[skip] {tag} already complete", flush=True)
            continue

        consensus, alpha = tag_config(tag, args)
        cmd = [
            "go",
            "run",
            str(BENCHRUNNER),
            "-base-config",
            str(BASE_CONFIG),
            "-out",
            str(out_dir),
            "-tag",
            tag,
            "-repeat",
            str(args.repeat),
            "-shards",
            str(args.shards),
            "-nodes",
            str(args.nodes),
            "-consensus",
            consensus,
            "-brokers",
            str(args.brokers),
            "-tx-number",
            str(args.tx_number),
            "-tx-injection-speed",
            str(args.tx_injection_speed),
            "-block-interval",
            str(args.block_interval),
            "-epoch-duration",
            str(args.epoch_duration),
            "-tx-source-seed",
            str(args.tx_source_seed),
            "-broker-selection-seed",
            str(args.broker_selection_seed),
            "-malicious-broker-ratio",
            f"{alpha:.4f}",
            "-malicious-behavior",
            args.malicious_behavior,
            "-proof-timeout-ms",
            str(args.proof_timeout_ms),
            "-timeout",
            args.timeout,
            "-skip-build",
        ]

        print(f"[run] {tag} ({consensus}, alpha={alpha:.2f}, repeat={args.repeat})", flush=True)
        result = subprocess.run(cmd, cwd=ROOT)
        if result.returncode != 0:
            failures.append(tag)
            print(f"[fail] {tag} exit={result.returncode}", file=sys.stderr, flush=True)
        else:
            print(f"[ok] {tag}", flush=True)

    if not args.no_analyze:
        tag_dirs = [str(out_dir / t) for t in all_tags if (out_dir / t).is_dir()]
        if tag_dirs:
            analyze = [
                sys.executable,
                str(ROOT / "scripts" / "bench" / "analyze.py"),
                *tag_dirs,
                "--out",
                str(out_dir / "comparison.json"),
                "--csv",
                str(out_dir / "comparison.csv"),
            ]
            print("[analyze] " + " ".join(analyze), flush=True)
            subprocess.run(analyze, cwd=ROOT, check=False)

    if failures:
        print("failed tags: " + ", ".join(failures), file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
