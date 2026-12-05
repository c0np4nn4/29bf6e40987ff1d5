import argparse
import json
import hashlib
import os
import platform
import ssl
import tarfile
from pathlib import Path
import random
import subprocess
import sys
import time
from common import ROOT, save

p = argparse.ArgumentParser()
p.add_argument("--repetitions", type=int, default=3)
p.add_argument("--committee", type=int, choices=[4, 7, 13])
p.add_argument("--workload", choices=["constant1", "grow1", "grow16"])
p.add_argument("--out", default=str(ROOT / "results/paper_matrix"))
a = p.parse_args()
if a.repetitions < 1:
    p.error("Repetitions must be positive.")
out = Path(a.out)
out.mkdir(parents=True, exist_ok=False)
paths = sorted([
    *ROOT.glob("rust/src/*.rs"),
    *ROOT.glob("contracts/src/*.sol"),
    *ROOT.glob("runner/*.py"),
    ROOT / "rust/Cargo.toml",
    ROOT / "rust/Cargo.lock",
    ROOT / "contracts/foundry.toml",
])
sources = {
    str(path.relative_to(ROOT)): hashlib.sha256(path.read_bytes()).hexdigest()
    for path in paths
}
dependencies = ROOT.parent / "requirements.lock.txt"
sources["requirements.lock.txt"] = hashlib.sha256(dependencies.read_bytes()).hexdigest()
save(out / "source_sha256.json", sources)
contract_build = {}
for contract_name in [
    "VessLedger",
    "GenerationBoard",
    "VessDisputes",
    "EvaluationBaseline",
]:
    artifact_path = ROOT / f"contracts/out/{contract_name}.sol/{contract_name}.json"
    artifact = json.loads(artifact_path.read_text())
    creation = bytes.fromhex(artifact["bytecode"]["object"].removeprefix("0x"))
    contract_build[contract_name] = dict(
        creation_code_bytes=len(creation),
        creation_code_sha256=hashlib.sha256(creation).hexdigest(),
        artifact_sha256=hashlib.sha256(artifact_path.read_bytes()).hexdigest(),
        compiler=artifact["metadata"]["compiler"],
        source_keccak256={
            key: value["keccak256"]
            for key, value in artifact["metadata"]["sources"].items()
        },
    )
save(out / "contract_build.json", contract_build)
with tarfile.open(out / "source_snapshot.tar.gz", "w:gz") as archive:
    for path in paths:
        archive.add(path, arcname=str(path.relative_to(ROOT)))
    archive.add(dependencies, arcname="requirements.lock.txt")


def output(command):
    result = subprocess.run(command, text=True, capture_output=True)
    return result.stdout.strip() or result.stderr.strip()


save(
    out / "environment.json",
    dict(
        platform=platform.platform(),
        cpu=json.loads(output(["lscpu", "-J"])),
        memory=Path("/proc/meminfo").read_text(),
        affinity=sorted(os.sched_getaffinity(0)),
        software={
            name: output([name, "--version"])
            for name in ["rustc", "cargo", "anvil", "forge"]
        },
        solidity_compiler=json.loads(
            (ROOT / "contracts/out/VessLedger.sol/VessLedger.json").read_text()
        )["metadata"]["compiler"],
        python=sys.version,
        openssl=ssl.OPENSSL_VERSION,
        python_packages=output([sys.executable, "-m", "pip", "freeze"]),
    ),
)
cases = []
rng = random.Random(20261203)
for repetition in range(1, a.repetitions + 1):
    block = []
    for n, k, f in [(4, 2, 1), (7, 3, 2), (13, 5, 4)]:
        if a.committee is not None and n != a.committee:
            continue
        for label, threshold, offline in [
            ("constant1", 128, 1),
            ("grow1", 160, 1),
            ("grow16", 160, 16),
        ]:
            if a.workload is not None and label != a.workload:
                continue
            block.append(
                dict(
                    name=f"n{n}_{label}_r{repetition}",
                    n=n,
                    k=k,
                    f=f,
                    grown_threshold=threshold,
                    offline=offline,
                    repetition=repetition,
                    workload=label,
                )
            )
    rng.shuffle(block)
    cases.extend(block)
save(
    out / "plan.json",
    dict(
        repetitions=a.repetitions,
        order_seed=20261203,
        cases=cases,
        clock="real wall time; complaint windows explicitly advanced on local chain",
        cold_start=True,
        format="difference",
        policy="cumulative",
        public_epoch3="no public recipients; state commitments still published as authenticated EIP-4844 blobs",
    ),
)
results = []
for index, case in enumerate(cases):
    path = out / case["name"]
    command = [
        sys.executable,
        str(ROOT / "runner/e2e.py"),
        "--out",
        str(path),
        "--participants",
        "1024",
        "--threshold",
        "128",
        "--growth",
        "256",
        "--workers",
        "16",
        "--format",
        "difference",
    ]
    for key in ["n", "k", "f", "grown_threshold", "offline"]:
        command.extend(["--" + key.replace("_", "-"), str(case[key])])
    started = time.time()
    print(f"START {index + 1}/{len(cases)} {case['name']}", flush=True)
    with (out / f"{case['name']}.log").open("w") as log:
        r = subprocess.run(command, stdout=log, stderr=subprocess.STDOUT)
    row = dict(**case, returncode=r.returncode, elapsed_seconds=time.time() - started)
    results.append(row)
    save(out / "progress.json", results)
    print("END", json.dumps(row), flush=True)
    if r.returncode:
        raise SystemExit(r.returncode)
save(
    out / "summary.json",
    dict(
        status="pass",
        runs=len(results),
        cases=len(cases) // a.repetitions,
        repetitions=a.repetitions,
        results=results,
    ),
)
