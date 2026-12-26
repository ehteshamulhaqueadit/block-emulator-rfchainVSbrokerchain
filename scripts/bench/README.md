# BrokerChain / RF-Chain benchmark harness

This directory contains the benchmark tooling for reproducible BrokerChain and
RF-Chain experiments on BlockEmulator-X.

## Modes

| `-consensus`    | Protocol                                      |
|-----------------|-----------------------------------------------|
| `static_relay`  | Static-sharding relay baseline                |
| `static_broker` | BrokerChain with static sharding              |
| `clpa_relay`    | CLPA + relay baseline                         |
| `clpa_broker`   | BrokerChain with CLPA                         |
| `rf_broker`     | RF-Chain with static sharding (rollback-free) |
| `rf_clpa`       | RF-Chain with CLPA (rollback-free)            |

Existing broker modes remain pure BrokerChain when `malicious_broker_ratio` is 0
(the default). Setting a positive ratio on `static_broker`/`clpa_broker` runs
the malicious-broker baseline (`MM_BrokerChain`/`MM_CLPA`): a destination shard
detects a missing/corrupted broker2 and the supervisor emits a rollback tx that
reverses theta1. RF modes always enable the manager-shard state and resolve a
detected malicious broker by compensating the recipient from the broker deposit
without rolling back theta1.

## Components

- `cmd/benchrunner` builds `consensusnode` and `supervisor` once, generates a
  per-run `config.yaml` and `ip_table.json`, launches a full cluster, waits for the
  supervisor to finish, and writes `run_meta.json` plus process logs.
- `scripts/bench/analyze.py` computes overall throughput, average/p50/p95/p99
  latency, resolved-transaction latency, CTX ratio, completion/resolution ratios,
  network bytes per transaction, and RF proof/compensation/rollback counts from
  the files written under `exp/results/`.
- `scripts/bench/run_matrix.py` runs the six paper comparison modes
  (NM/MM/RF ? BrokerChain/CLPA) across malicious-broker ratios, reusing the same
  seeds and parameters, then invokes `analyze.py`.
- `scripts/bench/test_analyze.py` contains unit tests for the analyzer accounting
  rules.
- `scripts/bench/brokerchain_base.yaml` is an example paper-like base config
  (4 nodes/shard, 2000 tx/block, 5 s block interval, 2000 tx/s injection,
  100 brokers, seeded synthetic transactions, relay fallback disabled, RF
  malicious ratio 0).

## Quick start (4 shards x 4 nodes)

Run from the repository root (cross-platform; works on Windows PowerShell too):

```powershell
go run ./cmd/benchrunner `
  -out exp/bench `
  -tag brokerchain_smoke `
  -repeat 1 `
  -shards 4 -nodes 4 `
  -consensus static_broker `
  -brokers 50 `
  -tx-number 2000 -tx-injection-speed 1000 `
  -block-interval 1000 -epoch-duration 10 `
  -timeout 3m
```

Then analyze the run:

```powershell
python scripts/bench/analyze.py exp/bench/brokerchain_smoke `
  --out exp/bench/brokerchain_smoke/analysis.json `
  --csv exp/bench/brokerchain_smoke/summary.csv
```

## Paper-like parameter sweeps

### One-command paper-trend comparison (Figures 4 and 5)

From the repository root:

```powershell
python scripts/bench/run_scaling.py
```

The default profile follows Sections 7.1–7.3 of *RF-Chain: A rollback-free
inter-shard transaction processing scheme against malicious brokers* (2026), specifically Figures 4
and 5. It runs 36 configurations: 12 points for each of these three modes.

| Mode | Consensus | Malicious broker fraction | Resolution |
|---|---|---:|---|
| NM_BrokerChain | `static_broker` | 0% | Honest execution |
| MM_BrokerChain | `static_broker` | 50% | Rollback |
| RF-Chain_Broker | `rf_broker` | 50% | Deposit compensation |

The shard sweep uses 2, 4, 6, 8, 10, 12, 14, 16 shards with 100 brokers.
The broker sweep uses 10, 40, 70, 100 brokers with 8 shards. These are the
paper's exact x-axis values (8 and 70, not 7). Four nodes/shard, injection at
2,000 tx/s, 2,000 tx/block, and a five-second block interval match the paper.
MM and RF select the same fixed fraction of malicious brokers using the same
seed; the `mixed` attack drops theta2 or sends a smaller value. The actual
fraction of attacked cross-shard originals can differ because broker selection,
liquidity and RF reputation differ; it is recorded rather than assumed to be 50%.

This is a **trend validation**, not an exact replication. The default uses
20,000 seeded synthetic transfers instead of the paper's first million Ethereum
transactions, RF initial liquidity 10,000,000 per broker and a 30 s proof timeout.
The network now models the paper's **5 Mbps per directed peer link**. Both
direct gRPC and libp2p queue remote messages at the receiver until their
serialization, same-link queueing, and optional one-way propagation delay
have elapsed. Independent peers and opposite directions do not share a
bandwidth budget; local self-messages are not artificially delayed. In
direct mode the serialized protobuf request and five-byte gRPC message
header count toward serialization. The libp2p mode counts serialized
consensus messages. Transport framing, acknowledgements, network control
traffic, packet loss, jitter and physical NIC contention are not explicitly
modeled. This is application-level delivery emulation, not physical link
shaping; actual local processing time and consensus polling intervals still
contribute to latency. The paper does not specify propagation delay, so the
default is zero added delay. Set `--network-latency-ms` for a separate
latency sensitivity experiment. Network counters measure WrappedMsg bytes,
not all charged framing bytes.

The emulator performs a rollback resolution rather than
repeated resubmission/rollback cycles, so absolute MM latency may differ.
The paper's hardware and actual Ethereum trace are also not bundled. Use
`--dataset <local-XBlock-format-CSV>` and `--tx-number 1000000` if you have
the matching data; ensure the transaction amount units and RF liquidity are
compatible (raw Ethereum wei may exceed the prototype's configured liquidity).

Open the generated files in `exp/bench_scaling_paper_network/`.
Previous unrestricted-network results remain under their original paths.
Every new run records the bandwidth and latency settings in its configuration,
metadata and results CSV.

| File | Contents |
|---|---|
| `throughput_vs_shards.svg` | Completed TPS vs shard count, grouped bars |
| `latency_vs_shards.svg` | Mean confirmation latency (seconds/tx) vs shard count |
| `throughput_vs_brokers.svg` | Completed TPS vs broker count, grouped bars |
| `latency_vs_brokers.svg` | Mean confirmation latency (seconds/tx) vs broker count |
| `scaling_shards.csv`, `scaling_brokers.csv` | Comparison data (mean and sample standard deviation) |
| `summary.csv`, `runs.csv`, `results.json` | Aggregated and per-run data, including completion/resolution, latency, actual proof and rollback/compensation counts |
| `trend_comparison.csv` | Paper-reported directions vs measured endpoint trends; shard throughput slopes before and after 8 |
| `rf_vs_mm.csv` | Measured RF/MM comparisons and RF throughput overhead relative to NM |
| `experiment_manifest.json` | Workload, settings and dataset/config hash for reproducibility |

The plotted throughput uses successfully completed originals / measurement
epoch span (rollbacks are failed, compensations successful). The plotted latency
includes all resolved originals, including MM rollbacks, measured from original
creation to final commit/resolution. Both active-window and epoch-span TPS,
and completed-only latency, are retained in CSV. Invalid/time-out/missing runs
are marked failed, excluded from graphs, and cause a nonzero exit. No measurement
is reshaped to match the paper. All resolved originals must be accounted for;
MM/RF proof and resolution counts must agree, and MM/RF must observe attacks.

Useful variations:

```powershell
# Preview all planned configurations without starting nodes.
python scripts/bench/run_scaling.py --dry-run

# Resume an interrupted run, reusing only successful matching configurations.
python scripts/bench/run_scaling.py --resume

# All six Figure 4/5 modes (includes NM_CLPA, MM_CLPA, RF-Chain_CLPA).
python scripts/bench/run_scaling.py --include-clpa --out exp/bench_scaling_paper_network_clpa

# Three repeats per configuration (108 runs for three modes).
python scripts/bench/run_scaling.py --out exp/bench_scaling_paper_network_repeats --repeat 3

# Small 4x4 smoke test of the three modes, not a paper data point.
python scripts/bench/run_scaling.py --out exp/bench_scaling_network_smoke --sweep shards --shards 4 --fixed-brokers 10 --tx-number 300 --tx-injection-speed 100 --block-interval 1000 --epoch-duration 10 --proof-timeout-ms 5000 --timeout 3m

# Honest-only benchmark under the new shaped network.
python scripts/bench/run_scaling.py --profile honest --repeat 3

# Separate network sensitivity experiment with added 20 ms one-way delay.
python scripts/bench/run_scaling.py --network-bandwidth-bps 5000000 --network-latency-ms 20 --out exp/bench_scaling_paper_20ms
```

Use `--fixed-shards`, `--fixed-brokers`, `--shards`, `--brokers`, and the other
options to control the experiment. A different malicious fraction can be
selected using `--malicious-broker-ratio`; NM stays at zero. Use a separate
output directory with a changed experimental configuration. Do not run two
clusters simultaneously on the same machine during performance measurements.

### Manual sweeps

Use `-base-config scripts/bench/brokerchain_base.yaml` to start from the
paper-like defaults, then override one parameter per tag. For example, to vary
the shard count `k`:

```powershell
foreach ($k in 2, 4, 8, 16) {
  go run ./cmd/benchrunner `
    -base-config scripts/bench/brokerchain_base.yaml `
    -out exp/bench -tag "k_$k" -shards $k `
    -tx-number 20000 -tx-injection-speed 2000 `
    -block-interval 5000 -timeout 20m
}
python scripts/bench/analyze.py exp/bench/k_2 exp/bench/k_4 exp/bench/k_8 exp/bench/k_16 `
  --out exp/bench/sweep_k.json --csv exp/bench/sweep_k.csv
```

Other dimensions:

- Number of brokers `bs`: override `-brokers 10|20|...|100`.
- Injection rate: override `-tx-injection-speed 1000|2000|3000`.
- Nodes per shard `n`: override `-nodes 4|8|16` (ports are generated from
  `-port-base`, one 100-port block per shard and 10 ports per node).
- Consensus variant:
  `-consensus static_broker|clpa_broker|static_relay|clpa_relay|rf_broker|rf_clpa`.

## Full local comparison matrix

`run_matrix.py` builds the node binaries once, runs all six modes across the
paper's malicious-broker ratios (default `0.1,0.3,0.5,0.7`), and writes
`comparison.csv` / `comparison.json`:

```powershell
python scripts/bench/run_matrix.py `
  --out exp/bench_matrix --repeat 2
```

The default matrix is a local 4?4 validation matrix (20 brokers, 300 txs, 1 s
block interval, 3 s proof timeout). Use `--skip-existing` to resume interrupted
runs, `--only tag1,tag2` to rerun a subset, and override `--shards`, `--nodes`,
`--brokers`, `--tx-number`, `--tx-injection-speed`, `--block-interval`,
`--epoch-duration`, and `--proof-timeout-ms` for paper-like scale runs. For
example:

```powershell
python scripts/bench/run_matrix.py `
  --out exp/bench_matrix_paperlike --repeat 1 `
  --brokers 100 --tx-number 2000 --tx-injection-speed 2000 `
  --block-interval 5000 --epoch-duration 20 --proof-timeout-ms 8000 `
  --timeout 3m --alphas 0.5
```

Run the analyzer tests with:

```powershell
python -m unittest discover -s scripts/bench -p "test_*.py"
```

## RF-Chain parameters and outputs

RF parameters can be set in the `system.rf_chain` section of the base YAML or
overridden per run:

| Flag                        | Meaning / default                        |
|-----------------------------|------------------------------------------|
| `-malicious-broker-ratio`   | malicious broker fraction alpha, default 0 |
| `-malicious-behavior`       | `mixed` (default), `drop`, or `value`    |
| `-proof-timeout-ms`         | broker2 validation timeout, default 8000 |
| `-initial-liquidity`        | broker liquidity L, default 1000000      |
| `-initial-reputation`       | initial reputation, default 100          |
| `-reputation-max`           | reputation cap, default 100              |
| `-min-reputation`           | r_min for broker exclusion, default 60   |
| `-reputation-reward`        | reward per honest tx, default 1          |
| `-reputation-penalty`       | penalty per proof, default 5             |

Malicious behaviors: `drop` omits broker2 (resolved by a timeout proof),
`value` halves broker2 value (resolved by a mismatch proof), and `mixed`
deterministically splits malicious brokers between the two.

Example RF run with malicious brokers:

```powershell
go run ./cmd/benchrunner `
  -out exp/bench -tag rf_malicious_smoke `
  -shards 4 -nodes 4 `
  -consensus rf_broker `
  -brokers 50 -tx-number 2000 -tx-injection-speed 1000 `
  -block-interval 1000 -epoch-duration 10 `
  -malicious-broker-ratio 0.2 -malicious-behavior mixed `
  -proof-timeout-ms 3000 -timeout 3m
```

In addition to the standard broker stats and `network_stats.csv`, RF/MM runs
write:

- `rf_chain_summary.csv`: mode (`rf` or `mm`), consensus type, configured
  malicious ratio/behavior, actual malicious broker count, proof counts
  (mismatch/timeout), compensation/rollback tx counts, total compensated value,
  remaining pending txs, epoch, and excluded broker count.
- `rf_broker_state.csv`: per-broker malicious flag, reputation, activity,
  honest/malicious tx counts, deposit, locked deposit, compensation total, and
  exclusion flag.

Analyzer semantics: a compensation tx counts as a completed cross-shard
transaction (RF-Chain does not roll back theta1), whereas a rollback tx is
counted as resolved but not completed (`resolved_txs` = completed + rollbacks).
`latency_avg_s` / `latency_p95_s` are over completed transactions only (rollback
rows excluded), while `latency_resolved_avg_s` / `latency_resolved_p95_s`
include all resolved originals (compensation and rollback resolutions) for
paper-style confirmation-latency comparison. `throughput_resolved_tps` uses
`resolved_txs` instead of completed txs. RF/MM summary metrics are emitted as
`rf_mode`, `rf_proofs`, `rf_mismatch_proofs`, `rf_timeout_proofs`,
`rf_compensations`, `rf_rollbacks`, `rf_total_compensated_value`,
`rf_pending_txs`, and `rf_excluded_brokers`.

## Reproducibility and fairness notes

- Synthetic transactions are generated by `supervisor/txsource/randomsource`
  using a seeded PRNG (`tx_source_seed`). The same seed and configuration yield
  the same transaction stream.
- Broker selection is seeded with `broker_selection_seed` in both
  `pkg/broker` and `supervisor/committee/staticbroker.go`. RF-Chain manager
  state uses the same seed, and malicious broker selection is deterministic
  from the same seed and ratio.
- `tx_source_seed` and `broker_selection_seed` are recorded in `run_meta.json`
  together with every RF parameter for reproducibility.
- `enable_relay_fallback` is set to `false` by the runner by default, so the
  `static_broker` baseline measures pure broker-based cross-shard transactions
  and never silently falls back to the relay protocol. Pass `-relay-fallback`
  only if you explicitly want to reproduce the repo's historical fallback
  path.
- `network_stats.csv` is produced by supervisor from cumulative per-node
  traffic reports (`NodeNetStatMessageType`), with the supervisor's own row
  included. Counters measure protobuf wire sizes before transport overhead
  (gRPC/HTTP2 framing, TCP/IP headers), and follower reports may lag the final
  shutdown by up to one report interval.
- Result timestamps are written with nanosecond precision, and the analyzer
  uses all rows in `*_stats_detail_tx_info.csv` for latency percentiles.
- Each `run_XX` directory is recreated by the runner. `exp/` is git-ignored.
