import argparse

from pathlib import Path
import subprocess
import sys
import time
from common import ROOT, save

parser = argparse.ArgumentParser()
parser.add_argument("--out", type=Path, default=ROOT / "results/validation")
args = parser.parse_args()
out = args.out
out.mkdir(parents=True, exist_ok=False)
tasks = [
    ("crypto", ["test_cross_crypto.py"]),
    ("qualification", ["test_protocol.py", "qualification"]),
    ("cumulative", ["test_protocol.py", "cumulative"]),
    ("per_attempt", ["test_protocol.py", "per-attempt"]),
    ("disputes", ["test_disputes.py"]),
    ("recovery", ["test_recovery.py"]),
    ("cancel", ["test_recovery.py", "--cancel"]),
    ("n13_boundary", ["test_boundaries.py"]),
    ("n7_boundary", ["test_boundaries.py", "--n", "7", "--k", "3", "--f", "2"]),
    ("mixed", ["e2e.py", "--format", "mixed", "--crash"]),
    ("snapshot", ["e2e.py", "--format", "snapshot", "--policy", "per-attempt"]),
    ("difference", ["e2e.py", "--format", "difference"]),
]
results = []
for name, args in tasks:
    command = [
        sys.executable,
        str(ROOT / "runner" / args[0]),
        *args[1:],
        "--out",
        str(out / name),
    ]
    started = time.perf_counter_ns()
    with (out / f"{name}.log").open("w") as log:
        r = subprocess.run(command, stdout=log, stderr=subprocess.STDOUT)
    results.append(
        dict(
            suite=name,
            returncode=r.returncode,
            wall_ns=time.perf_counter_ns() - started,
        )
    )
    save(out / "index.json", results)
    print(name, r.returncode, flush=True)
    if r.returncode:
        raise SystemExit(r.returncode)
with (out / "staging.log").open("w") as log:
    r = subprocess.run(
        [
            sys.executable,
            str(ROOT / "runner/test_staging.py"),
            "--out",
            str(out / "staging"),
        ],
        cwd=ROOT / "runner",
        stdout=log,
        stderr=subprocess.STDOUT,
    )
results.append(dict(suite="staging", returncode=r.returncode))
save(out / "index.json", results)
if r.returncode:
    raise SystemExit(r.returncode)
save(out / "summary.json", dict(status="pass", suites=len(results), results=results))
