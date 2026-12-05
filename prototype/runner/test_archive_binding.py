import argparse, shutil
from e2e import Experiment
from common import save


def run(out):
    exp = Experiment(out)
    checks = []
    try:
        ids = list(range(1, 9))
        root = exp.generation("initial", None, 4, 0, 1)
        exp.enroll(ids, root)
        nonce = exp.generation("misrouting", root, 4, 1, 0, [8], ids)
        exp.reserve(nonce, ids, [8])
        exp.deliver(nonce, ids[:-1])
        dealers = exp.dealers
        exp.dealers = dealers[:3]
        try:
            exp.publish(nonce, [8], {3: "bad_opening"})
        finally:
            exp.dealers = dealers
        exp.commit(nonce, ids[:-1])
        directory = exp.archives[0].directory / "state"
        shutil.copyfile(
            directory / f"{nonce}-8-2.json", directory / f"{nonce}-8-1.json"
        )
        result = exp.recover_one(nonce, 8, delayed={(2, 1): 1000})
        assert (
            result["ready"]
            and result["unmatched_answers"] >= 1
            and result["reads"] == 3
            and result["rejected"] == 1
        ), result
        exp.reconstruct(nonce)
        checks.append(
            dict(
                test="valid-other-dealer-answer-does-not-suppress-required-replica-at-exact-k-plus-f-bound",
                **result,
            )
        )
        save(
            exp.out / "archive_binding_summary.json", dict(status="pass", checks=checks)
        )
    finally:
        exp.close()


if __name__ == "__main__":
    p = argparse.ArgumentParser()
    p.add_argument("--out", required=True)
    a = p.parse_args()
    run(a.out)
