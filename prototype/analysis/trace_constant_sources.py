import argparse
import hashlib
import json
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "runner"))
from common import ROOT, save
from e2e import Experiment
from web3 import Web3
import test_dispute_scaling as sweep

parser = argparse.ArgumentParser()
parser.add_argument("--out", type=Path, default=ROOT / "results/trace_constant_sources")
out = parser.parse_args().out
out.mkdir(parents=True, exist_ok=False)
rows = []
for threshold in (64, 128, 256, 512, 1024):

    class SameThresholdSource(Experiment):
        def generation(self, label, source, t, epoch, fmt, *args, **kwargs):
            return super().generation(
                label,
                source,
                threshold if label == "initial" else t,
                epoch,
                fmt,
                *args,
                **kwargs,
            )

    sweep.Experiment = SameThresholdSource
    path = out / f"t{threshold}"
    sweep.run(path, thresholds=(threshold,))
    result = json.loads((path / "trace_scaling.json").read_text())
    assert result["status"] == "pass"
    source = json.loads((path / "generation-0-initial.json").read_text())["state"]
    assert source["t"] == threshold
    receipt = next(
        r
        for r in json.loads((path / "receipts.json").read_text())
        if r["label"] == "faulty-evaluation-final"
    )
    abi = json.loads(
        (ROOT / "contracts/out/VessDisputes.sol/VessDisputes.json").read_text()
    )["abi"]
    fn, args = (
        Web3()
        .eth.contract(abi=abi)
        .decode_function_input(receipt["transaction"]["data"])
    )
    assert fn.fn_name == "finishEvaluation"
    for name in ["targetProof", "sourceProof"]:
        assert args[name]["count"] == threshold and args[name]["index"] == threshold - 1
        assert len(args[name]["siblings"]) == threshold.bit_length() - 1
    row = result["rows"][0]
    row["source_threshold"] = threshold
    row["final_row_openings"] = 2
    assert row["threshold"] == threshold and row["rounds"] == threshold.bit_length() - 1
    rows.append(row)
    save(out / "progress.json", rows)
    print(threshold, "pass", flush=True)
save(
    out / "summary.json",
    dict(
        status="pass",
        scope="certified/admitted candidate microbenchmarks; equal source and target thresholds; no lifecycle timing claim",
        rows=rows,
        source_script_sha256=hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
        base_sweep_sha256=hashlib.sha256(
            (ROOT / "runner/test_dispute_scaling.py").read_bytes()
        ).hexdigest(),
        binary_sha256=hashlib.sha256(
            (ROOT / "rust/target/release/vess-prototype").read_bytes()
        ).hexdigest(),
    ),
)
