import argparse
from common import ROOT, raw, signature, save
from e2e import Experiment


def run(out):
    exp = Experiment(out)
    checks = []
    try:
        ids = list(range(1, 9))
        root = exp.generation("initial", None, 4, 0, 1)
        exp.enroll(ids, root)
        all_dealers = exp.dealers
        exp.dealers = all_dealers[:3]
        nonce = exp.generation("unlisted-fourth-dealer", root, 4, 1, 0, [], ids)
        assert not exp.board.functions.hasRunKey(raw(nonce), 4).call()
        assert exp.board.functions.qualifiedDealers(raw(nonce)).call() == [1, 2, 3]
        exp.reserve(nonce, ids, [])
        p = exp.participants[1]
        for d in exp.dealers[:2]:
            packet = d.call(
                "make_record",
                nonce=nonce,
                recipient=1,
                pk=exp.keys[1]["enc"],
                mode="private",
                fault="wrong_evaluation" if d.id == 1 else "",
            )
            result = p.call(
                "receive_record", nonce=nonce, mode="private", record=packet["record"]
            )
        assert not result["ready"] and result["rejected"] == "private batch opening"
        packet = exp.dealers[2].call(
            "make_record",
            nonce=nonce,
            recipient=1,
            pk=exp.keys[1]["enc"],
            mode="private",
        )
        result = p.call(
            "receive_record", nonce=nonce, mode="private", record=packet["record"]
        )
        assert result["ready"]
        exp.tx(
            exp.ledger.functions.ack(raw(nonce), [1], [signature(result["signature"])]),
            "private-fault-repaired-ack",
        )
        exp.deliver(nonce, ids[1:])
        exp.commit(nonce, ids)
        exp.reconstruct(nonce)
        checks.append(
            dict(test="private-batch-rejects-wrong-E-and-combines-k-valid", pass_=True)
        )
        checks.append(
            dict(
                test="unlisted-dealer-receives-no-subshares-and-n-minus-f-progresses",
                qualified=[1, 2, 3],
            )
        )
        save(exp.out / "private_summary.json", dict(status="pass", checks=checks))
    finally:
        exp.close()


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument(
        "--out", default=str(ROOT.parent / "results/private_and_absent")
    )
    run(parser.parse_args().out)
