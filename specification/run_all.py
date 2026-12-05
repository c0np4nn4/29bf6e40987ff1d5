import os
import random
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from field import P
from lifecycle import (
    sample,
    by_name,
    children,
    E_per,
    E_cum,
    dealer_budget,
    admissible_per,
    admissible_cum,
    erasure_order,
    no_candidate_budget,
    no_source_charge,
    no_target_charge,
    linked,
    link_bounded,
    order_respecting,
    disclosure,
    plus_sets,
)
from shiftcheck import Run
from exposure import Model, from_cfg
import ledger
import recovery
import integration

COMMITTEES = ((4, 2, 1), (5, 2, 1), (7, 3, 2), (13, 5, 4))


def out(line=""):
    print(line, flush=True)


def examples():
    out("== Worked examples (exposure test: is the value determined by the view?) ==")
    res = []
    M = Model(4, 2)
    M.root("e", 3)
    M.transition("e", "a", 2)
    for c in (1, 2):
        M.partials("e", c)
        M.difference_records("e", "a", c)
    res.append((
        "Example 1 (aborted threshold reduction): secret determined",
        M.determines(M.s),
        True,
    ))

    def example2(
        retained, nD=4, kD=2, at_source=(0,), late=(1,), attempts=3, t=4, exposed=(4,)
    ):
        M = Model(nD, kD)
        M.root("s", t)
        for u in at_source:
            M.row("s", u)
        for i in exposed:
            M.partials("s", i)
        for k in range(1, attempts + 1):
            a = f"a{k}"
            M.transition("s", a, t, S=list(range(kD)))
            for i in exposed:
                M.difference_records("s", a, i)
            M.difference_records("s", a, k)
            if retained:
                for v in late:
                    M.row(a, v)
        M.transition("s", "n", t, S=list(range(kD)))
        for v in late:
            M.row("n", v)
        return M.determines(M.s)

    res.append((
        "Example 2, candidate shares retained by one dealer: secret determined",
        example2(True),
        True,
    ))
    res.append((
        "Example 2, candidates erased on abort: secret determined",
        example2(False),
        False,
    ))
    res.append((
        "Example 2, only two aborted attempts (cumulative rule admits both): secret determined",
        example2(True, attempts=2),
        False,
    ))
    res.append((
        "Example 2 at (7,3,2), two dealers at the source, one retaining dealer: secret determined",
        example2(True, 7, 3, (0, 1), (2,)),
        True,
    ))
    res.append((
        "Example 2 at (13,5,4), four dealers at the source, one retaining dealer: secret determined",
        example2(True, 13, 5, (0, 1, 2, 3), (4,)),
        True,
    ))
    res.append((
        "Example 2 at (9,5,2), two dealers at the source, two retaining dealers: secret determined",
        example2(True, 9, 5, (0, 1), (2, 3)),
        False,
    ))
    res.append((
        "Example 2 at (9,4,2), two dealers at the source, two retaining dealers: secret determined",
        example2(True, 9, 4, (0, 1), (2, 3)),
        True,
    ))
    res.append((
        "Minimal instance: t = 2, no exposed participant, two aborted attempts: secret determined",
        example2(True, attempts=2, t=2, exposed=()),
        True,
    ))

    def groups(nD, kD, X, grps, t=4, exposed=(9,)):
        M = Model(nD, kD)
        M.root("s", t)
        for u in X:
            M.row("s", u)
        for i in exposed:
            M.partials("s", i)
        for r, Y in enumerate(grps):
            for k in range(1, t - len(exposed) + 1):
                a = f"a{r}_{k}"
                M.transition("s", a, t, S=list(range(kD)))
                for i in exposed:
                    M.difference_records("s", a, i)
                M.difference_records("s", a, k)
                for y in Y:
                    M.row(a, y)
        prev = "s"
        for r, Y in enumerate(grps):
            M.transition(prev, f"n{r}", t, S=list(range(kD)))
            for y in Y:
                M.row(f"n{r}", y)
            prev = f"n{r}"
        return M.determines(M.s)

    res.append((
        "(9,5,2), two dealers at the source, retaining groups of two and one dealers: secret determined",
        groups(9, 5, (0, 1), [(2, 3), (4,)]),
        True,
    ))
    res.append((
        "(7,4,1), one dealer at the source, three retaining groups of one dealer: secret determined",
        groups(7, 4, (0,), [(1,), (2,), (3,)]),
        True,
    ))
    res.append((
        "(7,4,1), one dealer at the source, two retaining groups of one dealer: secret determined",
        groups(7, 4, (0,), [(1,), (2,)]),
        False,
    ))

    def past_share(kept):
        M = Model(4, 2)
        M.root("s", 3)
        M.transition("s", "a", 3, S=[0, 1])
        M.row("s", 0)
        M.difference_records("s", "a", 5)
        M.transition("s", "n", 3, S=[0, 1])
        for u in range(4):
            M.row("n", u)
        if kept:
            M.row("a", 1)
        return M.determines(M.ev("s", 0, 5))

    res.append((
        "past share, a retained candidate row is disclosed at the end: share of the recipient determined",
        past_share(True),
        True,
    ))
    res.append((
        "past share, the candidate rows were erased: share of the recipient determined",
        past_share(False),
        False,
    ))

    M = Model(4, 2)
    M.root("s", 3)
    M.transition("s", "a", 3)
    M.row("a", 0)
    M.row("a", 1)
    res.append((
        "kD retained shares of one aborted candidate: secret determined",
        M.determines(M.s),
        True,
    ))

    def complaint(nD, kD, f, clear, pairs):
        M = Model(nD, kD)
        M.root("s", 2)
        M.transition("s", "t", 2, S=list(range(kD)))
        for u in range(f):
            M.row("s", u)
            M.run_exposure("t", u)
        if clear:
            for d, w in pairs:
                M.opened("t", d, w)
        return M.determines(M.s)

    res.append((
        "(4,2,1): one delayed honest-to-honest subshare answered in the clear: secret determined",
        complaint(4, 2, 1, True, [(1, 2)]),
        True,
    ))
    res.append((
        "(4,2,1): the same complaint answered by a ciphertext: secret determined",
        complaint(4, 2, 1, False, [(1, 2)]),
        False,
    ))
    res.append((
        "(13,5,4): one delayed subshare answered in the clear: secret determined",
        complaint(13, 5, 4, True, [(4, 5)]),
        True,
    ))

    M = Model(4, 3)
    M.root("s0", 3)
    M.transition("s0", "s1", 3)
    M.transition("s1", "s2", 3)
    M.row("s0", 0)
    M.row("s1", 1)
    M.row("s2", 2)
    M.difference_records("s0", "s1", 7)
    M.difference_records("s1", "s2", 7)
    res.append((
        "mobile dealer exposure with a key-only recipient: its share at the third state determined",
        M.determines(M.ev("s2", 0, 7)),
        True,
    ))
    ok = True
    for name, got, want in res:
        ok &= got == want
        out(f"  {'ok ' if got == want else 'BAD'} {name}: {got}")
    out(f"  all examples as expected: {ok}")
    return ok


def secrecy_campaign(
    nD, kD, fD, trials, seed, policy, accept, retained=False, fmts=("diff", "snap")
):
    rng = random.Random(seed)
    n = bad = draws = 0
    while n < trials:
        draws += 1
        if draws > trials * 10000:
            raise RuntimeError(
                f"secrecy sampling exhausted: {policy}, accepted {n}/{trials}"
            )
        cfg = sample(rng, nD, kD, fD, retained=retained, fmts=fmts)
        if not dealer_budget(cfg, kD, fD) or not accept(cfg):
            continue
        n += 1
        try:
            mism = Run(cfg, nD, kD, rng.randrange(1, P)).check_secrecy(
                rng, rng.randrange(1, P), policy
            )
        except AssertionError:
            mism = ["construction failed"]
        bad += bool(mism)
    return n, bad


def static_cfg(rng, nD, kD, fD):
    cfg = sample(rng, nD, kD, fD, fmts=("diff",), tmin=3, tmax=5, interrupted=False)
    tmin = min(st["t"] for st in cfg)
    ids = list(range(1, 13))
    bn = by_name(cfg)
    Dall = set(rng.sample(range(nD), rng.randint(0, kD - 1)))
    Pall = set(rng.sample(ids, rng.randint(0, tmin - 1)))
    for st in cfg:
        st["delta"] = len(Pall)
        st["D"] = set(rng.sample(sorted(Dall), rng.randint(0, min(fD, len(Dall)))))
        st["retained"] = set()
        par = bn.get(st["parent"])
        both = sorted(st["D"] & par["D"]) if par else []
        st["C"] = set(rng.sample(both, rng.randint(0, len(both)))) if par else set()
        st["Pexp"] = set(rng.sample(sorted(Pall), rng.randint(0, len(Pall))))
        if par is not None:
            st["O"] = (
                set(ids)
                if rng.random() < 0.5
                else set(rng.sample(ids, rng.randint(0, 12)))
            )
            st["Q"] = sorted(
                d for d in range(nD) if d not in st["C"] or rng.random() < 0.7
            )
            st["S"] = st["Q"][:kD]
    return cfg


def unforgeability_campaign(nD, kD, fD, trials, seed, policy):
    rng = random.Random(seed)
    n = bad = draws = 0
    while n < trials:
        draws += 1
        if draws > trials * 10000:
            raise RuntimeError(
                f"past-share sampling exhausted: {policy}, accepted {n}/{trials}"
            )
        cfg = sample(rng, nD, kD, fD, retained=(policy == "cum"), tmin=3, tmax=6)
        ok = (
            admissible_cum(cfg)
            if policy == "cum"
            else (admissible_per(cfg) and erasure_order(cfg))
        )
        if not dealer_budget(cfg, kD, fD) or not ok:
            continue
        mains = [s for s in cfg if s["status"] in ("init", "committed")][:-1]
        cands = []
        for st in mains:
            E = E_cum(cfg, st) if policy == "cum" else E_per(cfg, st)
            free = [i for i in range(1, 13) if i not in E]
            if len(E) <= st["t"] - 2 and free:
                cands.append((st["name"], rng.choice(free)))
        if not cands:
            continue
        star, istar = rng.choice(cands)
        n += 1
        try:
            mism = Run(cfg, nD, kD, rng.randrange(1, P)).check_unforgeability(
                rng, rng.randrange(1, P), star, istar, policy
            )
        except AssertionError:
            mism = ["construction failed"]
        bad += bool(mism)
    return n, bad


def constructive():
    out(
        "== Constructive check: apply the correction to honest randomness, re-run, compare the complete view =="
    )
    tot = totbad = 0
    rows = []
    for nD, kD, fD in COMMITTEES:
        T = 2000 if nD <= 7 else 300
        per = secrecy_campaign(
            nD,
            kD,
            fD,
            T,
            100 + nD,
            "per",
            lambda c: admissible_per(c) and erasure_order(c),
        )
        cum = secrecy_campaign(
            nD, kD, fD, T, 200 + nD, "cum", admissible_cum, retained=True
        )
        rows.append((nD, kD, fD, per, cum))
        out(
            f"  ({nD},{kD},{fD})  per-attempt family, order-respecting: {per[1]} mismatches / {per[0]} executions;  "
            f"cumulative family, retained candidate rows: {cum[1]} / {cum[0]}"
        )
        tot += per[0] + cum[0]
        totbad += per[1] + cum[1]
    for nD, kD, fD in ((4, 2, 1), (7, 3, 2)):
        up = unforgeability_campaign(nD, kD, fD, 1000, 400 + nD, "per")
        uc = unforgeability_campaign(nD, kD, fD, 1000, 500 + nD, "cum")
        out(
            f"  ({nD},{kD},{fD})  unforgeability family: per-attempt {up[1]} / {up[0]}, cumulative {uc[1]} / {uc[0]}"
        )
        rng = random.Random(600 + nD)
        n = bad = 0
        while n < 1000:
            cfg = static_cfg(rng, nD, kD, fD)
            n += 1
            try:
                bad += bool(
                    Run(cfg, nD, kD, rng.randrange(1, P)).check_secrecy(
                        rng, rng.randrange(1, P), "static"
                    )
                )
            except AssertionError:
                bad += 1
        out(
            f"  ({nD},{kD},{fD})  static exposure, arbitrary difference recipients: {bad} / {n}"
        )
        tot += up[0] + uc[0] + n
        totbad += up[1] + uc[1] + bad
    for (nD, kD, fD), T in (((4, 2, 1), 1000), ((7, 3, 2), 1000), ((9, 5, 2), 500)):
        lb = secrecy_campaign(
            nD,
            kD,
            fD,
            T,
            1000 + nD,
            "per",
            lambda c, kD=kD: (
                admissible_per(c) and link_bounded(c, kD) and not order_respecting(c)
            ),
            retained=True,
        )
        out(
            f"  ({nD},{kD},{fD})  per-attempt family, link-bounded with retained rows outside the source set: "
            f"{lb[1]} / {lb[0]}"
        )
        tot += lb[0]
        totbad += lb[1]
    out(f"  TOTAL: {totbad} mismatches in {tot} executions")
    out("  negative controls (a wrong family must be detected):")
    negative_ok = True
    for nD, kD, fD in ((4, 2, 1), (7, 3, 2)):
        gap = lambda c: admissible_per(c) and not admissible_cum(c) and erasure_order(c)
        a = secrecy_campaign(nD, kD, fD, 500, 700 + nD, "unlinked", gap)
        b = secrecy_campaign(
            nD,
            kD,
            fD,
            500,
            800 + nD,
            "nosource",
            lambda c: no_source_charge(c) and erasure_order(c),
        )
        c = secrecy_campaign(
            nD,
            kD,
            fD,
            500,
            900 + nD,
            "norows",
            lambda c: (
                admissible_per(c)
                and not admissible_cum(c)
                and any(s["retained"] for s in c)
            ),
            retained=True,
        )
        out(
            f"  ({nD},{kD},{fD})  candidates not linked to the source: {a[1]} / {a[0]} detected;  "
            f"committed source charge dropped: {b[1]} / {b[0]};  "
            f"row factors that ignore retained candidate rows: {c[1]} / {c[0]}"
        )
        negative_ok &= all(x[1] > 0 for x in (a, b, c))
    return totbad == 0 and negative_ok


def pick_target(rng, cfg, kD, policy, plus, want):
    mains = [s for s in cfg if s["status"] in ("init", "committed")][:-1]
    cands = []
    for st in mains:
        E = E_cum(cfg, st) if policy == "cum" else E_per(cfg, st)
        if len(E) > st["t"] - 2:
            continue
        ab = [
            c
            for c in children(cfg, st["name"])
            if c["status"] == "aborted" and c["fmt"] == "diff"
        ]
        if want == "safe":
            rows = set(plus[st["name"]]) if policy == "cum" else linked(cfg, st, plus)
            free = [i for i in range(1, 13) if i not in E]
            if len(rows) >= kD or not free:
                continue
            pref = [i for c in ab for i in sorted(c["O"]) if i not in E]
            cands.append((
                st["name"],
                rng.choice(pref) if pref and rng.random() < 0.7 else rng.choice(free),
            ))
        else:
            for c in ab:
                for i in sorted(c["O"]):
                    if (
                        i not in E
                        and len(plus[st["name"]]) < kD
                        and len(set(plus[st["name"]]) | set(plus[c["name"]])) >= kD
                    ):
                        cands.append((st["name"], i))
    return rng.choice(cands) if cands else None


def past_share_campaign(nD, kD, fD, trials, seed, policy, want):
    rng = random.Random(seed)
    n = bad = det = draws = 0
    while n < trials:
        draws += 1
        if draws > trials * 10000:
            raise RuntimeError(
                f"disclosure sampling exhausted: {policy}/{want}, accepted {n}/{trials}"
            )
        cfg = sample(rng, nD, kD, fD, retained=True, tmin=3, tmax=6)
        ok = admissible_cum(cfg) if policy == "cum" else admissible_per(cfg)
        if not dealer_budget(cfg, kD, fD) or not ok:
            continue
        disc = disclosure(rng, cfg, nD)
        tgt = pick_target(rng, cfg, kD, policy, plus_sets(cfg, disc), want)
        if tgt is None:
            continue
        star, istar = tgt
        n += 1
        try:
            mism = Run(cfg, nD, kD, rng.randrange(1, P)).check_unforgeability(
                rng,
                rng.randrange(1, P),
                star,
                istar,
                policy,
                disc,
                naive=(want == "beyond"),
            )
        except AssertionError:
            mism = ["construction failed"]
        bad += bool(mism)
        M = from_cfg(cfg, nD, kD)
        for name, dealers in disc.items():
            for u in sorted(dealers):
                M.row(name, u)
        det += M.determines(M.ev(star, 0, istar))
    return n, bad, det


def pastshares():
    out(
        "== Past shares after a final disclosure of every dealer (rows of the last state, rows of aborted"
    )
    out(
        "   candidates that were not erased, rows of earlier states at lagging dealers) =="
    )
    ok = True
    tot = [0, 0, 0]
    neg = [0, 0, 0]
    for nD, kD, fD in ((4, 2, 1), (7, 3, 2)):
        c = past_share_campaign(nD, kD, fD, 1000, 2000 + nD, "cum", "safe")
        p = past_share_campaign(nD, kD, fD, 1000, 2100 + nD, "per", "safe")
        b = past_share_campaign(nD, kD, fD, 500, 2200 + nD, "per", "beyond")
        out(
            f"  ({nD},{kD},{fD})  cumulative policy, fewer than kD rows of the target: view changed in {c[1]} / {c[0]}, "
            f"share determined in {c[2]} / {c[0]}"
        )
        out(
            f"  ({nD},{kD},{fD})  per-attempt policy, fewer than kD linked rows: view changed in {p[1]} / {p[0]}, "
            f"share determined in {p[2]} / {p[0]}"
        )
        out(
            f"  ({nD},{kD},{fD})  per-attempt policy, kD rows of target and one aborted candidate: family without the "
            f"disclosed rows detected in {b[1]} / {b[0]}, share determined in {b[2]} / {b[0]}"
        )
        for k in range(3):
            tot[k] += c[k] + p[k]
            neg[k] += b[k]
        ok &= c[1] == c[2] == p[1] == p[2] == 0 and b[1] == b[2] == b[0]
    out(
        f"  TOTAL: conditions of the theorem hold: view changed in {tot[1]} / {tot[0]}, share determined in "
        f"{tot[2]} / {tot[0]};  candidate rows beyond the bound: share determined in {neg[2]} / {neg[0]}"
    )
    return ok


CELLS = [
    ("order-respecting; per-attempt rule holds", False, lambda c, k: admissible_per(c)),
    (
        "order-respecting; per-attempt rule holds, cumulative rule refuses",
        False,
        lambda c, k: admissible_per(c) and not admissible_cum(c),
    ),
    (
        "order-respecting; only the candidate condition is dropped",
        False,
        lambda c, k: no_candidate_budget(c) and not admissible_per(c),
    ),
    (
        "order-respecting; only the source charge of the committed attempt is dropped",
        False,
        lambda c, k: no_source_charge(c) and not admissible_per(c),
    ),
    (
        "order-respecting; only incoming recipients in source condition (3) are omitted",
        False,
        lambda c, k: no_target_charge(c) and not admissible_per(c),
    ),
    (
        "retained candidate rows; cumulative rule holds",
        True,
        lambda c, k: admissible_cum(c),
    ),
    (
        "retained candidate rows; per-attempt rule holds, cumulative rule refuses",
        True,
        lambda c, k: (
            admissible_per(c)
            and not admissible_cum(c)
            and any(s["retained"] for s in c)
        ),
    ),
    (
        "retained rows outside the source set, link-bounded; per-attempt rule holds, cumulative rule refuses",
        True,
        lambda c, k: (
            admissible_per(c)
            and not admissible_cum(c)
            and link_bounded(c, k)
            and not order_respecting(c)
        ),
    ),
    (
        "retained rows, link bound violated; per-attempt rule holds, cumulative rule refuses",
        True,
        lambda c, k: (
            admissible_per(c) and not admissible_cum(c) and not link_bounded(c, k)
        ),
    ),
]


def exposure():
    out(
        "== Exposure test on random lifecycles: in how many executions is the secret determined? =="
    )
    totals = [[0, 0] for _ in CELLS]
    for (nD, kD, fD), target, seed in (((4, 2, 1), 1000, 11), ((7, 3, 2), 500, 13)):
        rng = random.Random(seed)
        t0 = time.time()
        out(f"  committee ({nD},{kD},{fD}), {target} executions per class")
        for k, (label, retained, pred) in enumerate(CELLS):
            n = det = draws = 0
            while n < target:
                draws += 1
                if draws > target * 10000:
                    raise RuntimeError(
                        f"exposure sampling exhausted: {label}, accepted {n}/{target}"
                    )
                cfg = sample(rng, nD, kD, fD, retained=retained)
                if not dealer_budget(cfg, kD, fD) or not pred(cfg, kD):
                    continue
                n += 1
                M = from_cfg(cfg, nD, kD)
                det += M.determines(M.s)
            totals[k][0] += n
            totals[k][1] += det
            out(f"     {label:100s} determined in {det:4d} / {n}")
        out(f"     [{time.time() - t0:.0f} s]")
    out("  totals over both committees:")
    for (label, _, _), (n, det) in zip(CELLS, totals):
        out(f"     {label:100s} determined in {det:4d} / {n}")
    return all(totals[k][1] == 0 for k in (0, 1, 5, 7)) and all(
        totals[k][1] > 0 for k in (2, 3, 4, 6, 8)
    )


def ledger_checks():
    out("== Reservation ledger: executable specification ==")
    ok = True
    for policy in ("cum", "per"):
        passed, res = ledger.directed_tests(policy)
        ok &= passed
        out(
            f"  policy {policy}: {sum(g == w for _, g, w in res)} / {len(res)} directed checks pass"
        )
        v, ops = ledger.fuzz(policy, 4000, 60)
        ok &= v == 0
        out(
            f"     randomized runs with crash injection: {v} runs with a violated invariant / 4000 runs ({ops} operations)"
        )
        v2, _ = ledger.fuzz(policy, 4000, 60, persist_first=False)
        ok &= v2 > 0
        out(
            f"     negative control (certificate issued before the durable write): {v2} / 4000 runs violate an invariant"
        )
    out(
        "  one failure schedule (source threshold 8, delta = 1, incoming recipients {1,2}), three configurations:"
    )
    sc, sp = ledger.schedule("cum", "diff"), ledger.schedule("per", "diff")
    ss, ss2 = ledger.schedule("cum", "snap"), ledger.schedule("per", "snap")
    steps = [k for k, (name, _) in enumerate(sc) if not name.startswith("G")]
    ok &= all(ss[k] == ss2[k] for k in steps)
    for (name, a), (_, b), (_, c) in ((sc[k], sp[k], ss[k]) for k in steps):
        out(f"     {name}")
        if a == b == c:
            out(f"        all configurations: {a}")
        else:
            out(f"        cumulative, difference records:  {a}")
            out(f"        per-attempt, difference records: {b}")
            out(f"        snapshot records, either policy: {c}")
    out(
        "  step G, mixed formats: a snapshot attempt reserves {3,4,5} and aborts; a difference attempt retries"
    )
    out(
        "  with {6,7}.  The formats belong to the attempts, so every configuration gives the same values:"
    )
    for label, obs in (("cumulative", sc), ("per-attempt", sp)):
        st, charged, control = [v for name, v in obs if name.startswith("G")][0]
        ok &= (st, charged) == ("OK", [1, 2, 6, 7])
        out(
            f"     {label}: retry {st}, charged to the source {charged};"
            f" negative control (L_sigma also grows for snapshot attempts): retry {control}"
        )
        if label == "cumulative":
            ok &= control == "SOURCE_REFUSED"
    want = {
        "diff": [(True, 1), (True, 1), (False, 2), (False, 2)],
        "snap": [(True, 1), (True, 1), (True, 2), (True, 2)],
    }
    for fmt, obs in (("diff", sc), ("diff", sp), ("snap", ss), ("snap", ss2)):
        ok &= [v for name, v in obs if name.startswith("H")][0] == want[fmt]
    out(
        "  step H, participant crash: the pairs are (final share satisfies (4), installs) for a crash before and"
    )
    out(
        "  after the atomic install, and for the faulty variants without the state check and with two writes."
    )
    want_i = {
        "diff": ((6, "nu2", 2, True), ("nu2", 2), ("nu2", 2)),
        "snap": ((3, "nu2", 1, True), ("nu1", 1), ("nu1", 3)),
    }
    for fmt, obs in (("diff", sc), ("diff", sp), ("snap", ss), ("snap", ss2)):
        ok &= [v for name, v in obs if name.startswith("I")][0] == want_i[fmt]
    out(
        "  step I, return after two missed refreshes, (7,3,2): (records read, final state, installs, (4)) of the"
    )
    out(
        "  correct participant, then (final state, installs) under the source rule for both formats and without"
    )
    out(
        "  the epoch check; after the restart, the token of nu2 arrives again and a token of nu1 arrives late."
    )
    for nD, fD in ((4, 1), (5, 1), (7, 2), (13, 4), (3, 1), (6, 2)):
        out(
            f"  (nD,fD)=({nD},{fD}): certificate for a revision is unique = {ledger.quorum_uniqueness(nD, fD)}"
        )
    return ok


def recovery_checks():
    out("== Recovery with answers in any order (Lemma 4.1) ==")
    ok, rows = recovery.campaign()
    out(
        "  r_i admitted records, r_i - fD - kD valid records never answered, up to fD faulty records,"
    )
    out(
        "  answers in random order, and a mismatching answer before an answer with probability 1/4;"
    )
    out("  negative control: one more valid record unanswered, no canceling pair")
    for (nD, kD, fD), r, u, n, cor, mx, loc, nfin, nwrong, mm in rows:
        out(
            f"  ({nD},{kD},{fD})  r_i = {r:2d}, {u} unanswered: correct {cor} / {n}, max. reads {mx} (kD + fD = {kD + fD}),"
            f" localization {loc};  control: finished {nfin} / {n}, wrong share {nwrong}"
        )
    tot = sum(x[3] for x in rows)
    out(
        f"  total: correct {sum(x[4] for x in rows)} / {tot};  control: finished {sum(x[7] for x in rows)} / {tot}"
    )
    out(
        f"  mismatching answers, discarded and requested again without a read: {sum(x[9] for x in rows)}"
    )
    for (nD, kD, fD), n, cor, mx, agg in recovery.canceling():
        ok &= cor == agg == n and mx == kD
        out(
            f"  ({nD},{kD},{fD})  canceling pair answered first, r_i = {nD}: correct {cor} / {n}, accepted by the"
            f" aggregate test {agg} / {n}, max. reads {mx}"
        )
    table_ok, table_rows = recovery.table10()
    ok &= table_ok
    out(
        "  Table 10 workload reconstructed with NEW seed 2710 (not the missing historical run):"
    )
    for committee, cancel, n, cor, agg, loc, reads in table_rows:
        out(
            f"    {committee}, canceling={cancel}: correct {cor}/{n}, aggregate {agg}, localization {loc}, max. reads {reads}"
        )
    return ok


def canon(v):
    if isinstance(v, bool):
        return "true" if v else "false"
    if isinstance(v, (list, tuple)):
        return "[" + ",".join(canon(x) for x in v) + "]"
    return str(v)


def schedule_canonical():
    for config, (policy, fmt) in (
        ("cum-diff", ("cum", "diff")),
        ("per-diff", ("per", "diff")),
        ("cum-snap", ("cum", "snap")),
        ("per-snap", ("per", "snap")),
    ):
        for k, (_, v) in enumerate(ledger.schedule(policy, fmt)):
            print(f"{config}|{k:02d}|{canon(v)}")


if __name__ == "__main__":
    if not __debug__:
        sys.exit("Assertion-based checks require Python without -O")
    what = sys.argv[1] if len(sys.argv) > 1 else "all"
    if what not in (
        "examples",
        "ledger",
        "recovery",
        "constructive",
        "pastshares",
        "exposure",
        "integration",
        "all",
        "schedule",
    ):
        sys.exit("Unknown check: " + what)
    if what == "schedule":
        schedule_canonical()
        sys.exit(0)
    results = {}
    if what in ("examples", "all"):
        results["examples"] = examples()
    if what in ("ledger", "all"):
        results["ledger"] = ledger_checks()
    if what in ("recovery", "all"):
        results["recovery"] = recovery_checks()
    if what in ("integration", "all"):
        counts = integration.campaign()
        out(
            "== Integrated generation / reservation / recovery / participant installation =="
        )
        out(
            "  lifecycles {}, attempts {}, simulated restarts {}, faulty-record recoveries {}".format(
                *counts
            )
        )
        results["integration"] = counts[0] == 200 and all(x > 0 for x in counts[1:])
    if what in ("constructive", "all"):
        results["constructive"] = constructive()
    if what in ("pastshares", "all"):
        results["pastshares"] = pastshares()
    if what in ("exposure", "all"):
        results["exposure"] = exposure()
    out()
    out(
        "SUMMARY: "
        + ", ".join(f"{k}: {'pass' if v else 'FAIL'}" for k, v in results.items())
    )
    sys.exit(0 if results and all(results.values()) else 1)
