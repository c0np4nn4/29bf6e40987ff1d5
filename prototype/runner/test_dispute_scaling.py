import argparse
import math

from common import ROOT, raw, point, signature, opening, save
from e2e import Experiment
from test_disputes import endpoints, DEPOSIT


def run(out, thresholds=(64, 128, 256, 512, 1024)):
    exp = Experiment(out)
    rows = []
    checks = []
    try:
        dispute = exp.chain.deploy("VessDisputes", (exp.ledger.address, 60))
        exp.tx(exp.ledger.functions.setAdjudicator(dispute.address), "set-adjudicator")
        baseline = exp.chain.deploy("EvaluationBaseline", (exp.ledger.address,))
        root = exp.generation("initial", None, 8, 0, 1)
        exp.enroll(list(range(1, 17)), root)
        for t in thresholds:
            served = list(range(1, t + 1))
            nonce = exp.generation("trace-" + str(t), root, t, 1, 0, [16], served)
            exp.reserve(nonce, served, [16])
            exp.publish(nonce, [16], {1: "wrong_evaluation"})
            st = exp.states[nonce]
            old = exp.states[root]

            def evidence(dealer):
                entry = exp.records[nonce, 16, dealer]
                a = entry["archived"]
                b = a["blob"]
                return (
                    exp.metadata(entry["packet"]),
                    b"".join(
                        raw(b[k])
                        for k in ["versioned_hash", "z", "y", "commitment", "proof"]
                    ),
                    opening(a["opening"]),
                )

            def trace(dealer, offset=None):
                row = exp.native.call("token_row", target=st, source=old, dealer=dealer)
                kw = {} if offset is None else dict(offset=offset)
                return exp.native.call("trace", row=row, recipient=16, **kw)

            def play(dealer, claim, defend, wanted, label):
                id = dispute.functions.nextId().call()
                first = len(exp.chain.receipts)
                exp.tx(
                    dispute.functions.openEvaluation(
                        evidence(dealer), endpoints(claim)
                    ),
                    label + "-open",
                    value=DEPOSIT,
                )
                exp.tx(
                    dispute.functions.respondEvaluation(id, endpoints(defend)),
                    label + "-respond",
                    sender=exp.chain.accounts[dealer],
                )
                rounds = 0
                while True:
                    game = dispute.functions.games(id).call()
                    lo, hi = game[5], game[6]
                    if hi == lo + 1:
                        break
                    mid = (lo + hi) // 2
                    exp.tx(
                        dispute.functions.midpoint(
                            id,
                            point(claim["values"][mid]),
                            opening(claim["openings"][mid]),
                        ),
                        label + "-claimant-midpoint",
                    )
                    exp.tx(
                        dispute.functions.midpoint(
                            id,
                            point(defend["values"][mid]),
                            opening(defend["openings"][mid]),
                        ),
                        label + "-dealer-midpoint",
                        sender=exp.chain.accounts[dealer],
                    )
                    rounds += 1

                def row_entry(state):
                    values = state["rows"][dealer - 1]
                    if lo >= len(values):
                        return (0, 0), (0, 0, [])
                    tree = exp.native.call("merkle", values=values)
                    return point(values[lo]), opening(tree["openings"][lo])

                a, ap = row_entry(st)
                b, bp = row_entry(old)
                receipt = exp.tx(
                    dispute.functions.finishEvaluation(id, a, ap, b, bp),
                    label + "-final",
                )
                event = dispute.events.Judgment().process_receipt(receipt)[0]["args"]
                assert event["outcome"] == wanted
                assert rounds <= math.ceil(math.log2(t))
                return dict(
                    threshold=t,
                    dealer=dealer,
                    outcome=wanted,
                    rounds=rounds,
                    midpoint_transactions=2 * rounds,
                    final_gas=receipt.gasUsed,
                    total_gas=sum(
                        r["receipt"]["gasUsed"] for r in exp.chain.receipts[first:]
                    ),
                    transactions=len(exp.chain.receipts) - first,
                )

            result = play(1, trace(1), trace(1, 1), 2, "faulty-evaluation")
            assert result["rounds"] == int(math.log2(t))
            record = exp.records[nonce, 16, 2]["packet"]["record"]
            fn = baseline.functions.evaluate(
                raw(nonce),
                2,
                16,
                point(record["evaluation"]),
                [point(p) for p in st["rows"][1]],
                [point(p) for p in old["rows"][1]],
            )
            assert fn.call()
            direct = exp.tx(fn, "direct-anchored-evaluation")
            result["direct_gas"] = direct.gasUsed
            result["direct_calldata_bytes"] = exp.chain.receipts[-1]["calldata_bytes"]
            rows.append(result)
            if t == thresholds[0]:
                bond = exp.ledger.functions.dealerBond(2).call()
                honest = trace(2)
                false = trace(2, 1)
                good = play(2, false, honest, 1, "honest-dealer-false-claimant")
                assert exp.ledger.functions.dealerBond(2).call() == bond
                checks.append(dict(test="timely-honest-dealer-never-slashed", **good))
                id = dispute.functions.nextId().call()
                exp.tx(
                    dispute.functions.openEvaluation(evidence(2), endpoints(false)),
                    "timeout-claim-open",
                    value=DEPOSIT,
                )
                exp.tx(
                    dispute.functions.respondEvaluation(id, endpoints(honest)),
                    "timeout-dealer-respond",
                    sender=exp.chain.accounts[2],
                )
                mid = t // 2
                exp.tx(
                    dispute.functions.midpoint(
                        id,
                        point(honest["values"][mid]),
                        opening(honest["openings"][mid]),
                    ),
                    "timeout-dealer-midpoint",
                    sender=exp.chain.accounts[2],
                )
                exp.chain.advance(61)
                receipt = exp.tx(
                    dispute.functions.timeoutEvaluation(id), "claimant-non-response"
                )
                event = dispute.events.Judgment().process_receipt(receipt)[0]["args"]
                assert event["outcome"] == 1 and event["nonResponse"]
                assert exp.ledger.functions.dealerBond(2).call() == bond
                checks.append(
                    dict(
                        test="claimant-timeout-preserves-honest-dealer-bond",
                        gas=receipt.gasUsed,
                    )
                )
            log = exp.ledger.functions.logs(raw(root)).call()
            abort = exp.ledger.functions.abort(raw(nonce), log[0] + 1, log[1])
            exp.tx(abort, "abort-microbenchmark-candidate")
            exp.tx(abort, "idempotent-abort-replay")
            for dealer in exp.dealers:
                dealer.call("abort", nonce=nonce)
            exp.tx(
                exp.ledger.functions.fundDealer(1),
                "replenish-fault-injection-bond",
                value=10**17,
            )
            save(
                exp.out / "trace_scaling.json",
                dict(status="running", rows=rows, checks=checks),
            )
        nonce = exp.generation(
            "omitted-record", root, 8, 1, 0, [16], list(range(1, 17))
        )
        exp.reserve(nonce, list(range(1, 17)), [16])
        exp.deliver(nonce, list(range(1, 16)))
        all_dealers = exp.dealers
        exp.dealers = all_dealers[:3]
        try:
            exp.publish(nonce, [16])
        finally:
            exp.dealers = all_dealers
        exp.commit(nonce, list(range(1, 16)))
        assert exp.ledger.functions.admission(raw(nonce), 16, 4).call()[0] == b"\0" * 32
        sig = exp.participants[16].call(
            "availability_signature",
            nonce=nonce,
            dealer=4,
            claimant=exp.chain.accounts[0],
        )["signature"]
        id = dispute.functions.nextId().call()
        exp.tx(
            dispute.functions.openAvailability(raw(nonce), 16, 4, signature(sig)),
            "omitted-record-challenge",
            value=DEPOSIT,
        )
        exp.chain.advance(61)
        receipt = exp.tx(
            dispute.functions.timeoutAvailability(id), "omitted-record-non-response"
        )
        assert dispute.events.Judgment().process_receipt(receipt)[0]["args"][
            "nonResponse"
        ]
        checks.append(
            dict(test="omitted-record-cannot-answer-after-commit", gas=receipt.gasUsed)
        )
        exp.recover(nonce, [16])
        exp.reconstruct(nonce)
        save(
            exp.out / "trace_scaling.json",
            dict(
                status="pass",
                scope="certified admitted-candidate microbenchmark; full lifecycle measured separately",
                rows=rows,
                checks=checks,
            ),
        )
    finally:
        exp.close()


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--out", default=str(ROOT.parent / "results/trace_scaling"))
    parser.add_argument(
        "--thresholds", type=int, nargs="+", default=[64, 128, 256, 512, 1024]
    )
    args = parser.parse_args()
    if any(t < 1 for t in args.thresholds):
        parser.error("Thresholds must be positive.")
    run(args.out, thresholds=args.thresholds)
