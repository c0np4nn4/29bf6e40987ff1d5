import time
from common import ROOT, save
from e2e import Experiment
from test_protocol import expect_error


def campaign(out, cancel=False):
    exp = Experiment(
        out, n=7 if cancel else 4, k=3 if cancel else 2, f=2 if cancel else 1
    )
    checks = []
    try:
        ids = list(range(1, 11))
        recipient = 10
        online = ids[:-1]
        root = exp.generation("initial", None, 5, 0, 1)
        exp.enroll(ids, root)

        def refresh(epoch, fault):
            nonlocal root
            nonce = exp.generation(
                "recovery-" + str(epoch), root, 5, epoch, 0, [recipient], ids
            )
            exp.reserve(nonce, ids, [recipient])
            exp.deliver(nonce, online)
            exp.publish(nonce, [recipient], fault)
            exp.commit(nonce, online)
            root = nonce
            return nonce

        def read(nonce, j):
            return exp.archives[0].call_parallel(
                "get", nonce=nonce, recipient=recipient, dealer=j
            )

        def accept(nonce, record):
            exp.public_state(exp.participants[recipient], nonce)
            return exp.participants[recipient].call(
                "receive_record", nonce=nonce, mode="archive", archived=record
            )

        if cancel:
            nonce = refresh(1, {1: "wrong_evaluation", 2: "wrong_evaluation"})
            for j in [1, 2, 3]:
                result = accept(nonce, read(nonce, j))
            assert result["ready"] and result["reads"] == 3 and not result["localized"]
            exp.participants[recipient].call("commit", nonce=nonce)
            exp.reconstruct(nonce)
            checks.append(
                dict(test="two-invalid-evaluations-cancel-in-aggregate", **result)
            )
        else:
            nonce = refresh(1, {1: "wrong_evaluation"})
            malformed = read(nonce, 2)
            malformed["record"]["signature"]["s"] = "00" * 32
            expect_error(lambda: accept(nonce, malformed), "authentication")
            result = accept(nonce, read(nonce, 1))
            assert result["reads"] == 1
            result = accept(nonce, read(nonce, 2))
            assert not result["ready"] and result["localized"]
            checks.append(
                dict(
                    test="over-bound-no-success-before-restoration",
                    available=[1, 2],
                    ready=False,
                )
            )
            result = accept(nonce, read(nonce, 3))
            assert result["ready"] and result["reads"] == 3 and result["localized"]
            exp.participants[recipient].call("commit", nonce=nonce)
            exp.reconstruct(nonce)
            checks.append(dict(test="at-bound-recovery-after-restoration", **result))
            for epoch, fault in [(2, "bad_pop"), (3, "bad_opening")]:
                nonce = refresh(epoch, {1: fault})
                result = accept(nonce, read(nonce, 1))
                assert not result["ready"]
                duplicate = accept(nonce, read(nonce, 1))
                assert duplicate["duplicate"] and duplicate["reads"] == 1
                result = accept(nonce, read(nonce, 2))
                assert not result["ready"]
                result = accept(nonce, read(nonce, 3))
                assert result["ready"] and result["reads"] == 3
                exp.participants[recipient].call("commit", nonce=nonce)
                exp.reconstruct(nonce)
                checks.append(dict(test=fault + "-bound-and-dedup", **result))
            nonce = refresh(4, {})
            started = time.perf_counter_ns()
            delayed = {(a.id, 1): 1500 for a in exp.archives}
            result = exp.recover_one(nonce, recipient, delayed=delayed)
            assert result["completion_ns"] < 1_500_000_000 and result["reads"] == 2
            checks.append(dict(test="no-head-of-line-blocking", **result))
            exp.reconstruct(nonce)
            nonce = refresh(5, {})
            exp.archives[0].proc.kill()
            exp.archives[0].proc.wait(timeout=10)
            for j in [1, 2]:
                record = exp.archives[1].call_parallel(
                    "get", nonce=nonce, recipient=recipient, dealer=j
                )
                result = accept(nonce, record)
            assert result["ready"]
            exp.participants[recipient].call("commit", nonce=nonce)
            exp.archives[0].restart()
            exp.reconstruct(nonce)
            checks.append(
                dict(test="actual-archive-process-failure-and-restart", **result)
            )
        save(
            exp.out / "recovery_fault_summary.json", dict(status="pass", checks=checks)
        )
    finally:
        exp.close()


if __name__ == "__main__":
    import argparse

    p = argparse.ArgumentParser()
    p.add_argument("--cancel", action="store_true")
    p.add_argument("--out")
    a = p.parse_args()
    campaign(
        a.out
        or ROOT
        / ("results/recovery_cancel_01" if a.cancel else "results/recovery_faults_01"),
        a.cancel,
    )
