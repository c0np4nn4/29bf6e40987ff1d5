import argparse
import copy
from common import ROOT, raw, point, save
from e2e import Experiment
from test_protocol import expect_error


def run(out):
    exp = Experiment(out)
    checks = []
    try:
        ids = list(range(1, 9))
        root = exp.generation("initial", None, 4, 0, 1)
        exp.enroll(ids, root)
        first = exp.generation("first", root, 4, 1, 0, [8], ids)
        exp.reserve(first, ids, [8])
        certificate = copy.deepcopy(exp.last_certificate)
        bad = copy.deepcopy(certificate)
        bad["tuple"]["recipients"] = [7]
        expect_error(
            lambda: exp.dealers[1].call("verify_certificate", **bad), "signature"
        )
        bad = copy.deepcopy(certificate)
        bad["signatures"] = bad["signatures"][:2]
        expect_error(lambda: exp.dealers[1].call("verify_certificate", **bad), "quorum")
        exp.deliver(first, ids[:-1])
        exp.publish(first, [8])
        log = exp.ledger.functions.logs(raw(root)).call()
        commit = exp.ledger.functions.commit(raw(first), log[0] + 1, log[1])
        exp.commit(first, ids[:-1])
        exp.tx(commit, "idempotent-commit-replay")
        rotated = exp.dealers[0].call("rotate_record_key")
        exp.tx(
            exp.ledger.functions.rotateDealer(1, point(rotated["pk"])),
            "rotate-certificate-signer",
        )
        expect_error(
            lambda: exp.dealers[1].call("verify_certificate", **certificate),
            "stale certificate",
        )
        checks.append(
            dict(
                test="certificate-quorum-tuple-binding-current-key-generation",
                pass_=True,
            )
        )
        second = exp.generation("second", first, 4, 2, 0, [], ids)
        exp.reserve(second, ids, [])
        exp.deliver(second, ids)
        assert (
            exp.participants[8].call("status")["current"] == root
            and second in exp.participants[8].call("status")["staged"]
        )
        exp.commit(second, ids[:-1])
        expect_error(
            lambda: exp.participants[8].call("commit", nonce=second), "remains staged"
        )
        assert second in exp.participants[8].call("status")["staged"]
        exp.recover(first, [8])
        status = exp.participants[8].call("status")
        assert status["current"] == first and second in status["staged"]
        result = exp.participants[8].call("commit", nonce=second)
        assert result["installed"]
        assert exp.participants[8].call("commit", nonce=second)["duplicate"]
        expect_error(
            lambda: exp.participants[8].call("commit", nonce=first), "regression"
        )
        exp.reconstruct(second, [1, 2, 3, 8])
        checks.append(
            dict(
                test="future-difference-token-retained-through-older-install",
                pass_=True,
            )
        )
        save(exp.out / "staging_summary.json", dict(status="pass", checks=checks))
    finally:
        exp.close()


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--out", default=str(ROOT.parent / "results/staging"))
    run(parser.parse_args().out)
