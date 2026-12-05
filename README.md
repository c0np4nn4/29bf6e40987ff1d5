# Artifact

The artifact implements the protocol in Rust and Solidity, checks its exposure rules in Python, and compares crash recovery in Python and Rust. A fresh checkout generates its own results.

## Setup

Tested on Linux with Python 3.13, Rust 1.93, Foundry 1.5.1, and Solidity 0.8.30. Install Rust and Foundry, then run from this directory.

```sh
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.lock.txt
cargo fetch --locked --manifest-path prototype/rust/Cargo.toml
forge build --root prototype/contracts
python artifact.py build
```

## Run the full evaluation

```sh
# Run every paper experiment and generate the combined report.
python artifact.py all --out results/full
```

This builds the prototype, runs model verification and benchmarks, validates the prototype, measures nine lifecycles, and generates the report. See `results/full/campaign_all.json` for task status and `results/full/prototype/matrix/` for the result CSVs. Allow about 75 minutes and tens of GB. Use a fresh output directory for a new run or add `--resume` to continue with the same options. Keep Python assertions enabled.

## Run the paper experiments by stage

After [Setup](#setup), the following block runs the same experiments as `all`. Run it from the repository root with a fresh output directory. Each command uses that directory so the final report can read both the validation and lifecycle results.

```sh
out=results/paper-by-stage

# Tables 2, 4, 8, 9 and 10: check exposure, ledger rules, recovery and the Python/Rust failure schedule.
python artifact.py verify --out "$out"

# Appendix model and crash-recovery checks: run 880 model trials and 20 Rust failure schedules.
python artifact.py model --out "$out"

# Prototype fault checks and Table 11: test protocol faults and measure bisection and both direct dispute baselines.
python artifact.py validate --out "$out"

# Tables 3, 5, 6, 7 and 12: measure lifecycle time, refresh stages, publication, recovery and resources across all nine runs.
python artifact.py matrix --out "$out"

# Generate the result CSVs and combined report under "$out/prototype/matrix/".
python artifact.py report --out "$out" --with-validation
```

## Paper tables

The table maps individual commands to the tables in the revised paper. Paths are relative to `--out` (default `results/COMMAND`, or `results/full` for `all`). Bare CSV filenames are under `prototype/matrix/`. In a full run, `verification/python_full.txt` contains the ledger, exposure, and recovery output for Tables 2, 8, and 10. Fresh runs measure their own timings, resource use, and transaction gas.

| Table | Command | Main code | Output and selection |
|---|---|---|---|
| 1. Notation | — | Definitions in the paper | — |
| 2. Exposure charging | `ledger` | [lifecycle.py](specification/lifecycle.py), [ledger.py](specification/ledger.py) | `logs/ledger.log` checks the rules |
| 3. End-to-end times | `matrix` then `report` | [matrix.py](prototype/runner/matrix.py), [e2e.py](prototype/runner/e2e.py), [actor.rs](prototype/rust/src/actor.rs) | `runs.csv` and `refresh_stages.csv`, workload `grow16`, epoch 3 for refresh |
| 4. Specification checks | `verify` | [run_all.py](specification/run_all.py), [verify.py](specification/verify.py) | `verification/python_full.txt`, `verification/verification.json` |
| 5. Refresh stages | `matrix` then `report` | [e2e.py](prototype/runner/e2e.py), [actor.rs](prototype/rust/src/actor.rs) | `refresh_stages.csv`, workload `grow16`, epochs 1–3 |
| 6. Publication gas and blobs | `matrix` then `report` | [e2e.py](prototype/runner/e2e.py), [VessLedger.sol](prototype/contracts/src/VessLedger.sol), [blob.rs](prototype/rust/src/blob.rs) | `publication.csv`, all nine conditions |
| 7. Recovery times | `matrix` then `report` | [e2e.py](prototype/runner/e2e.py), [actor.rs](prototype/rust/src/actor.rs) | `runs.csv` for two-refresh catch-up, `recovery.csv` for individual samples |
| 8. Exposure by class | `exposure` | [lifecycle.py](specification/lifecycle.py), [exposure.py](specification/exposure.py) | `logs/exposure.log` |
| 9. Failure schedule | `verify` | [ledger.py](specification/ledger.py), [ledger.rs](ledger-check/src/ledger.rs), [participant.rs](ledger-check/src/participant.rs) | Compare `verification/schedule_python.txt` and `verification/schedule_rust.txt` (72 observations). The final row follows from the record formats in Table 2. |
| 10. Recovery trials | `recovery` | [recovery.py](specification/recovery.py) | `logs/recovery.log`, 170 trials with seed 2710 |
| 11. Dispute costs | `trace-equal`, `direct-baseline` | [Bisection and two-row evaluation](prototype/analysis/trace_constant_sources.py), [certified token-row evaluation](prototype/analysis/direct_token_baseline.py) | `prototype/trace_equal/summary.json`, `prototype/direct_baseline/summary.json`. Divide gas by 1,000,000. |
| 12. Resource use | `matrix` then `report` | [e2e.py](prototype/runner/e2e.py), [prototype/analysis/report.py](prototype/analysis/report.py) | `runs.csv`, workload `grow16` |

- **Tables 3 and 5.** Use `lifecycle_s`, `issuance_s`, `enrollment_s`, and `catchup_s` from `runs.csv`. For the paper's refresh total, use `measured_stage_sum_seconds` from `refresh_stages.csv`. It sums the five measured stages and excludes coordination between them.
- **Table 7.** Use `catchup_s` for elapsed time. For the individual column, divide `complete_with_state_and_install_ns` by $10^9$ and take the median, minimum, and maximum of the 32 `grow16` samples per committee.
- **Table 12.** Use `phase_cpu_s` and `max_phase_end_rss_gib` directly. Divide `tls_edge_bytes` and `role_durable_bytes` by $2^{30}$ for GiB.

## Individual experiments

| Scope | Commands |
|---|---|
| Python specification | `examples`, `constructive`, `pastshares`, `exposure`, `ledger`, `schedule`, `recovery`, `integration`. Each writes `logs/COMMAND.log`. |
| Python/Rust comparison | `verify` checks fixed-seed output and compares both failure schedules. `quick` runs regressions and the schedule comparison. Both need Cargo. |
| Lifecycle | `matrix` runs three committees and three workloads. For one condition, add e.g. `--committee 4 --workload grow16`. `constant1` keeps threshold 128, while `grow1` and `grow16` raise it to 160 at epoch 2. The suffix counts offline participants. `e2e` runs a smaller configurable lifecycle. |
| Protocol and fault checks | `crypto`, `qualification`, `cumulative`, `per-attempt`, `disputes`, `recovery-faults`, `canceling-recovery`, `staging`, `archive-binding`, `private-and-absent`, `new-paths`. See the [prototype runners](prototype/runner/). |
| Committee and dispute checks | `boundary-5-2-1`, `boundary-7-4-1`, `boundary-9-5-2` test committee boundaries. `trace-source8` fixes the source threshold at eight. |
| Model and crash benchmarks | `model` runs the [model benchmark](specification/model_benchmark.py) and [Rust ledger checks](ledger-check/). [specification/analysis/report.py](specification/analysis/report.py) summarizes these results. |

Prototype checks write JSON under `prototype/` and logs under `logs/`. To include dispute and fault results in the matrix report, run `validate` and `matrix` with the same `--out`, then `report --with-validation`.

Timings cover one host with loopback TLS and a local Ethereum node. The block gas limit is disabled and deadlines advance logically. WAN latency and public-chain finality are outside the measurements.
