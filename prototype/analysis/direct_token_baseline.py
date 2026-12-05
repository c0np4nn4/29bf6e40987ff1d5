import argparse, json, hashlib, sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "runner"))
from common import ROOT, raw, point, save
from e2e import Experiment
from test_protocol import expect_error

parser = argparse.ArgumentParser()
parser.add_argument("--out", type=Path, required=True)
out = parser.parse_args().out
out.mkdir(parents=True, exist_ok=False)
artifact_path = (
    ROOT
    / "analysis/direct_baseline/out/DirectTokenRowBaseline.sol/DirectTokenRowBaseline.json"
)
artifact = json.loads(artifact_path.read_text())
rows = []
for t in [64, 128, 256, 512, 1024]:
    exp = Experiment(out / f"t{t}")
    try:
        contract = exp.chain.w3.eth.contract(
            abi=artifact["abi"], bytecode=artifact["bytecode"]["object"]
        )
        receipt = exp.tx(
            contract.constructor(exp.ledger.address), "deploy:DirectTokenRowBaseline"
        )
        baseline = exp.chain.w3.eth.contract(
            address=receipt.contractAddress, abi=artifact["abi"]
        )
        root = exp.generation("initial", None, t, 0, 1)
        exp.enroll(list(range(1, 17)), root)
        nonce = exp.generation(
            "direct-token-row", root, t, 1, 0, [16], list(range(1, t + 1))
        )
        exp.reserve(nonce, list(range(1, t + 1)), [16])
        exp.publish(nonce, [16])
        row = exp.native.call(
            "token_row", target=exp.states[nonce], source=exp.states[root], dealer=2
        )
        expected = point(exp.records[nonce, 16, 2]["packet"]["record"]["evaluation"])
        points = [point(p) for p in row]
        fn = baseline.functions.evaluate(raw(nonce), 2, 16, expected, points)
        assert fn.call()
        altered = points.copy()
        altered[0] = (0, 0)
        assert altered[0] != points[0]
        expect_error(
            lambda: baseline.functions.evaluate(
                raw(nonce), 2, 16, expected, altered
            ).call(),
            "certified token row",
        )
        assert not baseline.functions.evaluate(raw(nonce), 2, 16, (1, 2), points).call()
        receipt = exp.tx(fn, "direct-certified-token-row-evaluation")
        measurement = dict(
            threshold=t,
            source_threshold=t,
            gas=receipt.gasUsed,
            calldata_bytes=exp.chain.receipts[-1]["calldata_bytes"],
            curve_multiplications=t,
            curve_additions=t,
            anchor="quorum-certified H(X_j), including encoded length and all points",
            tampered_row_rejected=True,
            wrong_evaluation_returns_false=True,
        )
        rows.append(measurement)
        save(out / "progress.json", rows)
        print(t, receipt.gasUsed, flush=True)
    finally:
        exp.close()
source = ROOT / "analysis/direct_baseline/src/DirectTokenRowBaseline.sol"
save(
    out / "summary.json",
    dict(
        status="pass",
        scope="actual authenticated direct token-row evaluation; constant scratch memory; gas-only admitted-candidate microbenchmark; no full lifecycle claim",
        rows=rows,
        source_sha256=hashlib.sha256(source.read_bytes()).hexdigest(),
        script_sha256=hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
        artifact_sha256=hashlib.sha256(artifact_path.read_bytes()).hexdigest(),
        binary_sha256=hashlib.sha256(
            (ROOT / "rust/target/release/vess-prototype").read_bytes()
        ).hexdigest(),
    ),
)
