import math
from common import ROOT, raw, point, signature, header, decryption, opening, save
from e2e import Experiment

EMPTY = (0, 0, [])
ZERO_POINT = (0, 0)
DUMMY_DEC = (ZERO_POINT, (ZERO_POINT, ZERO_POINT, 0))
DEPOSIT = 10**15


def endpoints(trace):
    return (
        raw(trace["root"]),
        point(trace["values"][0]),
        point(trace["values"][-1]),
        opening(trace["openings"][0]),
        opening(trace["openings"][-1]),
    )


def campaign(out):
    exp = Experiment(out)
    checks = []
    try:
        contract = exp.chain.deploy("VessDisputes", (exp.ledger.address, 60))
        exp.tx(exp.ledger.functions.setAdjudicator(contract.address), "set-adjudicator")
        for method in [
            contract.functions.timeoutEvaluation,
            contract.functions.timeoutAvailability,
        ]:
            exp.tx(method(999999), "unknown-dispute-id-rejected", expect_success=False)
        checks.append(dict(test="unknown-dispute-ids-rejected", pass_=True))
        ids = list(range(1, 9))
        offline = [8]
        online = ids[:-1]
        root = exp.generation("initial", None, 6, 0, 1)
        exp.enroll(ids, root)

        def evidence(nonce, dealer):
            entry = exp.records[nonce, 8, dealer]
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

        def judgment(fn, label, outcome, **kw):
            receipt = exp.tx(fn, label, value=DEPOSIT, **kw)
            events = contract.events.Judgment().process_receipt(receipt)
            assert len(events) == 1 and events[0]["args"]["outcome"] == outcome, (
                label,
                events,
            )
            checks.append(
                dict(
                    test=label,
                    outcome=outcome,
                    gas=receipt.gasUsed,
                    non_response=events[0]["args"]["nonResponse"],
                )
            )
            return receipt

        def refresh(epoch, fault):
            nonlocal root
            nonce = exp.generation(f"fault-{epoch}", root, 6, epoch, 0, offline, ids)
            exp.reserve(nonce, ids, offline)
            exp.deliver(nonce, online)
            exp.publish(nonce, offline, fault)
            exp.commit(nonce, online)
            root = nonce
            return nonce

        nonce = refresh(1, {1: "bad_opening"})
        for dealer in (1, 2):
            r = exp.records[nonce, 8, dealer]["packet"]["record"]
            dp = exp.participants[8].call("decryption_proof", record=r)
            judgment(
                contract.functions.plaintext(
                    evidence(nonce, dealer),
                    header(r["header"]),
                    [int(x, 16) for x in r["component"]["c"]],
                    decryption(dp),
                ),
                f"plaintext-{'dealer' if dealer == 1 else 'claimant'}-loses",
                2 if dealer == 1 else 1,
            )
        r = exp.records[nonce, 8, 2]["packet"]["record"]
        judgment(
            contract.functions.plaintext(
                evidence(nonce, 2),
                header(r["header"]),
                [int(x, 16) for x in r["component"]["c"]],
                DUMMY_DEC,
            ),
            "invalid-decryption-proof",
            1,
        )
        altered = list(evidence(nonce, 2))
        meta = list(altered[0])
        meta[2] = 7
        altered[0] = tuple(meta)
        judgment(
            contract.functions.plaintext(
                tuple(altered),
                header(r["header"]),
                [int(x, 16) for x in r["component"]["c"]],
                DUMMY_DEC,
            ),
            "inadmissible-record",
            1,
        )
        unknown = list(evidence(nonce, 2))
        meta = list(unknown[0])
        meta[1] = exp.n + 1
        unknown[0] = tuple(meta)
        claimant = exp.chain.accounts[0]
        sink = "0x" + "00" * 20
        before = contract.functions.credit(claimant).call()
        sink_before = contract.functions.credit(sink).call()
        judgment(
            contract.functions.plaintext(
                tuple(unknown),
                header(r["header"]),
                [int(x, 16) for x in r["component"]["c"]],
                DUMMY_DEC,
            ),
            "unregistered-dealer-deposit-forfeited",
            1,
        )
        assert contract.functions.credit(claimant).call() == before
        assert contract.functions.credit(sink).call() == sink_before + DEPOSIT
        exp.recover(nonce, offline)
        exp.reconstruct(nonce)

        def availability(dealer):
            claimant = exp.chain.accounts[0]
            sig = exp.participants[8].call(
                "availability_signature", nonce=nonce, dealer=dealer, claimant=claimant
            )["signature"]
            id = contract.functions.nextId().call()
            exp.tx(
                contract.functions.openAvailability(
                    raw(nonce), 8, dealer, signature(sig)
                ),
                "open-availability",
                value=DEPOSIT,
            )
            return id

        id = availability(2)
        before = contract.functions.credit(exp.chain.accounts[0]).call()
        r = exp.records[nonce, 8, 2]["packet"]["record"]
        exp.tx(
            contract.functions.answerAvailability(
                id,
                evidence(nonce, 2),
                header(r["header"]),
                [int(x, 16) for x in r["component"]["c"]],
            ),
            "answer-availability",
        )
        assert (
            contract.functions.availability(id).call()[-1] == 1
            and contract.functions.credit(exp.chain.accounts[0]).call() - before
            == DEPOSIT - 10**12
        )
        checks.append(dict(test="availability-timely-service-fee", pass_=True))
        id = availability(3)
        bad = list(evidence(nonce, 3))
        bad[1] = b"\0" * 192
        r = exp.records[nonce, 8, 3]["packet"]["record"]
        exp.tx(
            contract.functions.answerAvailability(
                id,
                tuple(bad),
                header(r["header"]),
                [int(x, 16) for x in r["component"]["c"]],
            ),
            "invalid-availability-answer",
        )
        assert contract.functions.availability(id).call()[-1] == 0
        exp.chain.advance(61)
        receipt = exp.tx(
            contract.functions.timeoutAvailability(id), "availability-non-response"
        )
        event = contract.events.Judgment().process_receipt(receipt)[0]["args"]
        assert event["outcome"] == 2 and event["nonResponse"]
        checks.append(
            dict(test="availability-non-response-distinct", gas=receipt.gasUsed)
        )
        nonce = refresh(2, {1: "bad_pop"})
        r = exp.records[nonce, 8, 1]["packet"]["record"]
        exp.tx(exp.ledger.functions.fundDealer(1), "replenish-bond", value=10**17)
        judgment(
            contract.functions.plaintext(
                evidence(nonce, 1),
                header(r["header"]),
                [int(x, 16) for x in r["component"]["c"]],
                DUMMY_DEC,
            ),
            "invalid-pop-dealer-loses",
            2,
        )
        try:
            exp.participants[8].call("decryption_proof", record=r)
        except RuntimeError as error:
            assert "PoP" in str(error)
        else:
            raise AssertionError("DH proof exposed for invalid PoP")
        checks.append(dict(test="invalid-pop-no-DH-exposure", pass_=True))
        exp.recover(nonce, offline)
        nonce = refresh(3, {1: "wrong_evaluation"})
        exp.tx(exp.ledger.functions.fundDealer(1), "replenish-bond", value=10**17)
        st = exp.states[nonce]
        old = exp.states[st["source"]]
        row = exp.native.call("token_row", target=st, source=old, dealer=1)
        honest = exp.native.call("trace", row=row, recipient=8)
        dishonest = exp.native.call("trace", row=row, recipient=8, offset=1)
        checked_unknown = False

        def open_game(claim):
            nonlocal checked_unknown
            id = contract.functions.nextId().call()
            exp.tx(
                contract.functions.openEvaluation(evidence(nonce, 1), endpoints(claim)),
                "open-evaluation",
                value=DEPOSIT,
            )
            if not checked_unknown:
                balance = exp.chain.w3.eth.get_balance(contract.address)
                assert balance >= DEPOSIT
                for method in [
                    contract.functions.timeoutEvaluation,
                    contract.functions.timeoutAvailability,
                ]:
                    exp.tx(
                        method(999999),
                        "unknown-id-cannot-consume-live-escrow",
                        expect_success=False,
                    )
                assert exp.chain.w3.eth.get_balance(contract.address) == balance
                checks.append(
                    dict(
                        test="unknown-ids-preserve-funded-live-escrow",
                        escrow_balance=balance,
                    )
                )
                checked_unknown = True
            return id

        def play(claim, defend, expected, label):
            id = open_game(claim)
            exp.tx(
                contract.functions.respondEvaluation(id, endpoints(defend)),
                label + "-endpoints",
                sender=exp.chain.accounts[1],
            )
            rounds = 0
            while True:
                g = contract.functions.games(id).call()
                lo, hi = g[5], g[6]
                if hi == lo + 1:
                    break
                at = (lo + hi) // 2
                exp.tx(
                    contract.functions.midpoint(
                        id, point(claim["values"][at]), opening(claim["openings"][at])
                    ),
                    label + "-claimant-midpoint",
                )
                exp.tx(
                    contract.functions.midpoint(
                        id, point(defend["values"][at]), opening(defend["openings"][at])
                    ),
                    label + "-dealer-midpoint",
                    sender=exp.chain.accounts[1],
                )
                rounds += 1

            def row_open(state):
                values = state["rows"][0]
                if lo >= len(values):
                    return ZERO_POINT, EMPTY
                tree = exp.native.call("merkle", values=values)
                return point(values[lo]), opening(tree["openings"][lo])

            target, tp = row_open(st)
            source, sp = row_open(old)
            receipt = exp.tx(
                contract.functions.finishEvaluation(id, target, tp, source, sp),
                label + "-final-step",
            )
            event = contract.events.Judgment().process_receipt(receipt)[0]["args"]
            assert event["outcome"] == expected
            assert rounds <= math.ceil(math.log2(len(row)))
            checks.append(
                dict(
                    test=label,
                    outcome=expected,
                    rounds=rounds,
                    midpoint_transactions=2 * rounds,
                    final_step_gas=receipt.gasUsed,
                )
            )

        audit = exp.native.call(
            "screen_evaluations",
            target=st,
            source=old,
            dealer=1,
            records=[exp.records[nonce, 8, 1]["packet"]["record"]],
        )
        assert not audit["valid"]
        checks.append(dict(test="batched-evaluation-screen-finds-error", **audit))
        play(honest, dishonest, 2, "evaluation-dealer-loses")
        id = open_game(honest)
        receipt = exp.tx(
            contract.functions.respondEvaluation(id, endpoints(honest)),
            "copied-root-wrong-endpoint",
            sender=exp.chain.accounts[1],
        )
        assert (
            contract.events.Judgment().process_receipt(receipt)[0]["args"]["outcome"]
            == 2
        )
        checks.append(
            dict(test="copied-root-rejected-by-endpoints", gas=receipt.gasUsed)
        )
        false = exp.native.call("trace", row=row, recipient=8, offset=2, offset_at=1)
        bad = exp.native.call("trace", row=row, recipient=8, offset=1, offset_at=1)
        exp.tx(
            exp.ledger.functions.fundDealer(1), "fund-both-losers-check", value=10**17
        )
        bond = exp.ledger.functions.dealerBond(1).call()
        assert bond > 0
        claimant = exp.chain.accounts[0]
        payee = exp.chain.accounts[1]
        sink = "0x" + "00" * 20
        balances = {
            (contract.address, a): contract.functions.credit(a).call()
            for a in [claimant, payee, sink]
        }
        balances.update({
            (exp.ledger.address, a): exp.ledger.functions.credit(a).call()
            for a in [claimant, payee, sink]
        })
        play(false, bad, 3, "evaluation-both-lose")
        assert exp.ledger.functions.dealerBond(1).call() == 0
        for a in [claimant, payee]:
            assert contract.functions.credit(a).call() == balances[contract.address, a]
            assert (
                exp.ledger.functions.credit(a).call() == balances[exp.ledger.address, a]
            )
        assert (
            contract.functions.credit(sink).call()
            == balances[contract.address, sink] + DEPOSIT
        )
        assert (
            exp.ledger.functions.credit(sink).call()
            == balances[exp.ledger.address, sink] + bond
        )
        checks.append(
            dict(
                test="both-losers-actual-forfeitures-no-controller-refund",
                dealer_bond_forfeited=bond,
                claimant_deposit_forfeited=DEPOSIT,
            )
        )
        id = open_game(honest)
        exp.chain.advance(61)
        receipt = exp.tx(contract.functions.timeoutEvaluation(id), "evaluation-timeout")
        event = contract.events.Judgment().process_receipt(receipt)[0]["args"]
        assert event["outcome"] == 2 and event["nonResponse"]
        checks.append(dict(test="evaluation-dealer-non-response", gas=receipt.gasUsed))
        results = exp.recover(nonce, offline)
        assert all(r["reads"] <= exp.k + exp.f for r in results)
        exp.reconstruct(nonce)
        for epoch, fault in [(4, "bad_encoding"), (5, "bad_header")]:
            nonce = refresh(epoch, {1: fault})
            exp.tx(exp.ledger.functions.fundDealer(1), "replenish-bond", value=10**17)
            r = exp.records[nonce, 8, 1]["packet"]["record"]
            judgment(
                contract.functions.plaintext(
                    evidence(nonce, 1),
                    header(r["header"]),
                    [int(x, 16) for x in r["component"]["c"]],
                    DUMMY_DEC,
                ),
                fault + "-dealer-loses",
                2,
            )
            exp.recover(nonce, offline)
            exp.reconstruct(nonce)
        amount = exp.ledger.functions.credit(exp.chain.accounts[0]).call()
        assert amount > 0
        exp.tx(exp.ledger.functions.withdraw(), "withdraw-slash-credit")
        assert exp.ledger.functions.credit(exp.chain.accounts[0]).call() == 0
        exp.tx(contract.functions.withdraw(), "withdraw-dispute-credit")
        assert contract.functions.credit(exp.chain.accounts[0]).call() == 0
        checks.append(dict(test="real-escrow-withdrawals", ledger_credit=amount))
        save(
            exp.out / "dispute_summary.json",
            dict(status="pass", checks=checks, transactions=len(exp.chain.receipts)),
        )
    finally:
        exp.close()


if __name__ == "__main__":
    import argparse

    p = argparse.ArgumentParser()
    p.add_argument("--out", default=str(ROOT / "results/disputes_final"))
    a = p.parse_args()
    campaign(a.out)
