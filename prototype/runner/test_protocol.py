import argparse
from common import ROOT, raw, point, header, decryption, opening, save
from e2e import Experiment


def expect_error(fn, text=None):
    try:
        fn()
    except Exception as e:
        if text:
            assert text in str(e), (text, e)
        return str(e)
    raise AssertionError("expected rejection")


def campaign(out, policy):
    exp = Experiment(out, cumulative=policy == "cumulative")
    checks = []
    try:
        ids = list(range(1, 9))
        root = exp.generation("initial", None, 4, 0, 1)
        exp.enroll(ids, root)

        def rejected(fn, name):
            receipt = exp.tx(fn, name, expect_success=False)
            checks.append(dict(test=name, gas=receipt.gasUsed, expected_revert=True))

        def abort(nonce):
            source = exp.states[nonce]["source"]
            log = exp.ledger.functions.logs(raw(source)).call()
            exp.tx(exp.ledger.functions.abort(raw(nonce), log[0] + 1, log[1]), "abort")
            for p in [*exp.dealers, *exp.participants.values()]:
                p.call("abort", nonce=nonce)

        bad = exp.nonce("bad-precheck")
        rejected(
            exp.board.functions.startRun(raw(bad), raw(root), 4, 1000, 3, 8),
            "pre-generation-offline-bound",
        )
        rejected(
            exp.board.functions.startRun(raw(bad), raw(root), 4, 1000, 0, 3),
            "pre-generation-served-bound",
        )
        first = exp.generation("aborted-1", root, 4, 1, 0, [7], ids)
        expect_error(
            lambda: exp.dealers[0].call(
                "make_record",
                nonce=first,
                recipient=7,
                pk=exp.keys[7]["enc"],
                mode="release",
            ),
            "denied",
        )
        checks.append(dict(test="no-release-before-reservation", pass_=True))
        log = exp.ledger.functions.logs(raw(root)).call()
        first_revision = log[0] + 1
        first_root = log[1]
        reserve = exp.ledger.functions.reserve(
            raw(root), first_revision, first_root, raw(first), ids, [7]
        )
        exp.tx(reserve, "reserve-first")
        certificate = exp.ledger.functions.logs(raw(root)).call()[1]
        exp.tx(reserve, "idempotent-reserve-replay")
        assert exp.ledger.functions.logs(raw(root)).call()[0] == first_revision
        rejected(
            exp.ledger.functions.reserve(
                raw(root), first_revision, first_root, raw(first), ids, [6]
            ),
            "conflicting-CAS-replay",
        )
        exp.deliver(first, [1, 2])
        assert (
            exp.participants[1].call("status")["current"] == root
            and first in exp.participants[1].call("status")["staged"]
        )
        log = exp.ledger.functions.logs(raw(root)).call()
        rejected(
            exp.ledger.functions.commit(raw(first), log[0] + 1, log[1]),
            "missing-acks-and-public-records",
        )
        abort(first)
        assert (
            exp.participants[1].call("status")["current"] == root
            and first not in exp.participants[1].call("status")["staged"]
        )
        expect_error(
            lambda: exp.participants[1].call("commit", nonce=first), "not committed"
        )
        expect_error(
            lambda: exp.dealers[0].call(
                "make_record",
                nonce=first,
                recipient=7,
                pk=exp.keys[7]["enc"],
                mode="release",
            ),
            "denied",
        )
        assert reserve.call({"from": exp.chain.accounts[0]}) == certificate
        checks.append(
            dict(test="abort-erases-stage-and-idempotent-certificate", pass_=True)
        )
        second = exp.generation("aborted-2", root, 4, 1, 0, [8], ids)
        exp.reserve(second, ids, [8])
        abort(second)
        third = exp.generation("budget-third", root, 4, 1, 0, [6], ids)
        log = exp.ledger.functions.logs(raw(root)).call()
        fn = exp.ledger.functions.reserve(
            raw(root), log[0] + 1, log[1], raw(third), ids, [6]
        )
        if policy == "cumulative":
            rejected(fn, "cumulative-abort-union-bound")
            assert exp.ledger.functions.logs(raw(root)).call()[4] == 2
        else:
            exp.tx(fn, "per-attempt-retry-permitted")
            abort(third)
            assert exp.ledger.functions.logs(raw(root)).call()[4] == 0
            checks.append(dict(test="per-attempt-no-abort-union", pass_=True))
        snap = exp.generation("snapshot-after-aborts", root, 4, 1, 1, [8], ids)
        old_count = exp.ledger.functions.logs(raw(root)).call()[4]
        exp.reserve(snap, ids, [8])
        assert exp.ledger.functions.logs(raw(root)).call()[4] == old_count
        log = exp.ledger.functions.logs(raw(root)).call()
        defer = exp.ledger.functions.defer(raw(snap), log[0] + 1, log[1], 7)
        exp.tx(defer, "defer-off-service")
        deferred_log = exp.ledger.functions.logs(raw(root)).call()
        exp.tx(defer, "idempotent-defer-replay")
        assert exp.ledger.functions.logs(raw(root)).call() == deferred_log
        checks.append(
            dict(test="idempotent-defer-replay-preserves-entire-source-log", pass_=True)
        )
        expect_error(
            lambda: exp.dealers[0].call(
                "make_record",
                nonce=snap,
                recipient=7,
                pk=exp.keys[7]["enc"],
                mode="private",
            ),
            "denied",
        )
        exp.deliver(snap, [1, 2, 3, 4, 5, 6])
        exp.publish(snap, [8])
        fresh = exp.participants[7].call("renew_identity")
        deadline = exp.chain.w3.eth.get_block("latest")["timestamp"] + 50
        rejected(
            exp.ledger.functions.beginIssue(
                0,
                raw(root),
                point(fresh["enc"]),
                point(fresh["signer"]),
                deadline,
                False,
            ),
            "zero-identifier",
        )
        rejected(
            exp.ledger.functions.beginIssue(
                9,
                raw(root),
                point(exp.keys[1]["enc"]),
                point(fresh["signer"]),
                deadline,
                False,
            ),
            "encryption-key-reuse",
        )
        exp.tx(
            exp.ledger.functions.beginIssue(
                7,
                raw(root),
                point(fresh["enc"]),
                point(fresh["signer"]),
                deadline,
                True,
            ),
            "begin-pending-reissue",
        )
        log = exp.ledger.functions.logs(raw(root)).call()
        rejected(
            exp.ledger.functions.commit(raw(snap), log[0] + 1, log[1]),
            "pending-issuance-blocks-commit",
        )
        exp.chain.advance(51)
        exp.tx(exp.ledger.functions.expireIssue(7), "expire-pending-issuance")
        exp.commit(snap, [1, 2, 3, 4, 5, 6], crash=(1, "before_persist"))
        exp.recover(snap, [8])
        exp.enroll([7], snap, reissue=True)
        exp.reconstruct(snap)
        checks.append(
            dict(
                test="defer-pending-expiry-reissue-and-crash-before-install", pass_=True
            )
        )
        root = snap
        diff = exp.generation("historic-records", root, 4, 2, 0, [8], ids)
        exp.reserve(diff, ids, [8])
        exp.deliver(diff, ids[:-1])
        exp.publish(diff, [8])
        packet = exp.last_packets[0]
        rotated = exp.dealers[0].call("rotate_record_key")
        exp.tx(
            exp.ledger.functions.rotateDealer(1, point(rotated["pk"])),
            "rotate-before-recovery",
        )
        exp.commit(diff, ids[:-1])
        exp.recover(diff, [8])
        exp.reconstruct(diff)
        checks.append(dict(test="historic-record-signature-after-rotation", pass_=True))
        files = list(exp.out.glob(f"blob-{diff}-*.json"))
        import json

        blob = json.loads(files[0].read_text())
        tree = exp.native.call("merkle", values=[p["digest"] for p in exp.last_packets])
        kzg = b"".join(
            raw(blob[k]) for k in ["versioned_hash", "z", "y", "commitment", "proof"]
        )
        receipt = exp.chain.send(
            exp.ledger.functions.publish(
                raw(diff),
                0,
                kzg,
                [exp.metadata(p) for p in exp.last_packets],
                [opening(p) for p in tree["openings"]],
            ),
            "post-commit-blob-rejected",
            expect_success=False,
            blobs=[blob],
        )
        checks.append(
            dict(test="frozen-publication-real-blob-rejected", gas=receipt.gasUsed)
        )
        bad = json.loads(json.dumps(exp.records[diff, 8, 1]["archived"]))
        bad["record"]["signature"]["s"] = "00" * 32
        expect_error(
            lambda: exp.participants[8].call(
                "receive_record", nonce=diff, mode="archive", archived=bad
            ),
            "source mismatch",
        )
        checks.append(dict(test="difference-source-mismatch-before-read", pass_=True))
        save(
            exp.out / "protocol_summary.json",
            dict(
                status="pass",
                policy=policy,
                checks=checks,
                transactions=len(exp.chain.receipts),
            ),
        )
    finally:
        exp.close()


def qualification(out):
    exp = Experiment(out)
    checks = []
    try:
        root = exp.generation("initial", None, 4, 0, 1)
        ids = list(range(1, 9))
        exp.enroll(ids, root)

        def abort(nonce):
            exp.reserve(nonce, ids, [])
            log = exp.ledger.functions.logs(raw(root)).call()
            exp.tx(
                exp.ledger.functions.abort(raw(nonce), log[0] + 1, log[1]),
                "abort-test-candidate",
            )
            for d in exp.dealers:
                d.call("abort", nonce=nonce)

        for fault in [
            "bad_subshare",
            "bad_constant",
            "missing",
            "unanswered_missing",
            "bad_pop",
            "bad_encoding",
            "bad_length",
            "bad_header",
        ]:
            nonce = exp.generation(
                "qualification-" + fault, root, 4, 1, 0, [], ids, fault={4: fault}
            )
            q = exp.board.functions.qualifiedDealers(raw(nonce)).call()
            assert q == ([1, 2, 3, 4] if fault == "missing" else [1, 2, 3]), (fault, q)
            checks.append(dict(test=fault, qualified=q))
            abort(nonce)
        late = []

        def false_complaint(nonce, contributions):
            c = contributions[0]
            component = c["ciphertext"]["components"][1]
            w = exp.dealers[1].call(
                "contribution_witness", nonce=nonce, contribution=c, coefficient=1
            )
            args = [
                raw(nonce),
                1,
                2,
                header(c["ciphertext"]["header"]),
                [int(x, 16) for x in component["c"]],
                opening(w["record_proof"]),
                decryption(w["decryption"]),
                w["coefficient"],
                [point(p) for p in w["commitments"]],
                [opening(p) for p in w["proofs"]],
            ]
            assert exp.board.functions.complainInvalid(*args).call() is False
            exp.tx(
                exp.board.functions.complainInvalid(*args), "false-generation-complaint"
            )
            assert not exp.board.functions.disqualified(raw(nonce), 1).call()
            public = exp.board.functions.complainPublic(
                raw(nonce),
                1,
                2,
                header(c["ciphertext"]["header"]),
                [int(x, 16) for x in component["c"]],
                opening(w["record_proof"]),
            )
            assert public.call() is False
            exp.tx(public, "valid-ciphertext-public-complaint-void")
            late.append(public)
            assert not exp.board.functions.disqualified(raw(nonce), 1).call()
            args[6] = ((0, 0), ((0, 0), (0, 0), 0))
            assert exp.board.functions.complainInvalid(*args).call() is False
            exp.tx(
                exp.board.functions.complainInvalid(*args),
                "invalid-generation-decryption-proof",
            )
            checks.append(dict(test="false-complaints-do-not-disqualify", pass_=True))

        nonce = exp.generation(
            "false-complaints", root, 4, 1, 0, [], ids, hook=false_complaint
        )
        exp.tx(late[0], "late-generation-complaint-rejected", expect_success=False)
        checks.append(dict(test="late-generation-complaint-rejected", pass_=True))
        abort(nonce)
        nonce = exp.nonce("restart-abandons-run")
        exp.tx(
            exp.board.functions.startRun(raw(nonce), raw(root), 4, 1000, 0, 8),
            "start-abandoned-run",
        )
        exp.dealers[0].call("start_run", nonce=nonce, source=root, t=4)
        exp.dealers[0].restart()
        expect_error(
            lambda: exp.dealers[0].call("start_run", nonce=nonce, source=root, t=4),
            "abandoned",
        )
        checks.append(dict(test="real-restart-destroys-one-time-run-key", pass_=True))
        failed = exp.nonce("below-quorum")
        expect_error(
            lambda: exp.generation(
                "below-quorum",
                root,
                4,
                1,
                0,
                [],
                ids,
                fault={3: "bad_constant", 4: "bad_constant"},
            ),
            "generation aborted",
        )
        for d in exp.dealers:
            status = d.call("status")
            assert failed in status["aborted"] and failed not in status["active_runs"]
        checks.append(dict(test="below-quorum-abort-erases-all-run-keys", pass_=True))
        save(exp.out / "qualification_summary.json", dict(status="pass", checks=checks))
    finally:
        exp.close()


if __name__ == "__main__":
    p = argparse.ArgumentParser()
    p.add_argument("suite", choices=["cumulative", "per-attempt", "qualification"])
    p.add_argument("--out")
    a = p.parse_args()
    out = a.out or ROOT / f"results/protocol_{a.suite}_01"
    qualification(out) if a.suite == "qualification" else campaign(out, a.suite)
