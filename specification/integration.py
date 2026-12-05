import random

from field import P, bev
from lifecycle import sample, admissible_cum, admissible_per, link_bounded, by_name
from shiftcheck import Run
from ledger import Ledger, Participant
from recovery import recover


def campaign(runs=100, seed=3100):
    completed = attempts = restarts = recoveries = 0
    for policy in ("cum", "per"):
        rng = random.Random(seed)
        for _ in range(runs):
            nD, kD, fD = rng.choice(((4, 2, 1), (7, 3, 2)))
            for draw in range(100000):
                cfg = sample(
                    rng,
                    nD,
                    kD,
                    fD,
                    L=rng.choice((1, 3, 6)),
                    max_ab=1,
                    omax=1,
                    pmax=1,
                    tmin=3,
                    tmax=6,
                    retained=True,
                )
                if (
                    admissible_cum(cfg) if policy == "cum" else admissible_per(cfg)
                ) and (policy == "cum" or link_bounded(cfg, kD)):
                    break
            else:
                raise RuntimeError("integration sampling exhausted")
            alpha = rng.randrange(1, P)
            run = Run(cfg, nD, kD, alpha)
            states = run.execute(run.fresh(rng))
            bn = by_name(cfg)
            people, ledgers = {}, {}
            for i in range(1, 13):
                root = states["c0"]
                people[i] = Participant(
                    "c0", 0, bev(root["A"], 0, i), bev(root["M"], 0, i)
                )
            epochs = {"c0": 0}
            for st in cfg[1:]:
                if st["status"] == "interrupted":
                    continue
                attempts += 1
                src, name = st["parent"], st["name"]
                epoch = epochs[src] + 1
                epochs[name] = epoch
                parent = bn[src]
                if src not in ledgers:
                    ledgers[src] = Ledger(
                        parent["t"], st["delta"], parent["O"], policy, nD=nD, fD=fD
                    )
                ledger = ledgers[src]
                online = tuple(i for i in people if i not in st["O"])
                assert ledger.precheck(st["t"], st["O"], 12) == "OK"
                cmd = (
                    "reserve",
                    ledger.rev + 1,
                    ledger.root,
                    name,
                    name,
                    st["t"],
                    tuple(sorted(st["O"])),
                    online,
                    st["fmt"],
                )
                if rng.random() < 0.5:
                    assert ledger.submit(cmd, crash_after_persist=True)[0] == "CRASH"
                    restarts += 1
                    status, cert = ledger.submit(cmd)
                    assert status == "IDEMPOTENT"
                else:
                    status, cert = ledger.submit(cmd)
                    assert status == "OK"
                a, s = states[name], states[src]

                def pair(z, i):
                    v, rho = bev(a["A"], z, i), bev(a["M"], z, i)
                    if st["fmt"] == "diff":
                        v, rho = v - bev(s["A"], z, i), rho - bev(s["M"], z, i)
                    return v % P, rho % P

                for i, person in people.items():
                    person.trust_state(
                        name,
                        epoch,
                        alpha,
                        (bev(a["A"], 0, i) + alpha * bev(a["M"], 0, i)) % P,
                    )
                    if i in st["O"]:
                        for j in range(nD - fD):
                            assert ledger.release(name, i, cert, j)
                        rec, expected = {}, {}
                        for j in range(nD - fD):
                            v, rho = pair(j + 1, i)
                            expected[j] = (v + alpha * rho) % P
                            if j < fD:
                                v = (v + j + 1) % P
                            rec[j] = (v, rho, (v + alpha * rho) % P, True)
                        v0, r0 = pair(0, i)
                        order = list(rec)
                        rng.shuffle(order)
                        events = [("mismatch", order[0])] + [("ok", j) for j in order]
                        token, reads, _, _ = recover(
                            rec,
                            events,
                            kD,
                            alpha,
                            (v0 + alpha * r0) % P,
                            expected.__getitem__,
                            list(range(1, nD + 1)),
                        )
                        assert token == (v0, r0) and reads <= kD + fD
                        recoveries += 1
                    else:
                        assert ledger.deliver(name, i)
                        token = pair(0, i)
                    assert person.stage(name, src, name, epoch, st["fmt"], *token)
                if st["status"] == "aborted":
                    assert (
                        ledger.submit(("abort", ledger.rev + 1, ledger.root, name))[0]
                        == "OK"
                    )
                    for person in people.values():
                        assert person.on_abort(name) == "ABORTED"
                else:
                    deferred = online[-1]
                    assert (
                        ledger.submit((
                            "defer",
                            ledger.rev + 1,
                            ledger.root,
                            name,
                            deferred,
                        ))[0]
                        == "OK"
                    )
                    ledger.crash()
                    restarts += 1
                    for i in online[:-1]:
                        assert ledger.ack(name, i)
                    assert (
                        ledger.submit(("commit", ledger.rev + 1, ledger.root, name))[0]
                        == "OK"
                    )
                    for i, person in people.items():
                        assert person.on_commit(name, crash="after") == "CRASH"
                        restarts += 1
                        person.on_commit(name)
                        assert person.disk["sid"] == name
                        assert (person.disk["v"], person.disk["rho"]) == (
                            bev(a["A"], 0, i),
                            bev(a["M"], 0, i),
                        )
                        assert person.disk["n"] == epoch
                ledger.invariants()
            completed += 1
    return completed, attempts, restarts, recoveries


if __name__ == "__main__":
    print(campaign())
