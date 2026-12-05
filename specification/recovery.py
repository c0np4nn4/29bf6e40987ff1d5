import random

from field import P, bev, lagrange_at_zero


def recover(rec, events, kD, alpha, X0, Xz, z):
    def opens(j):
        v, rho, E, adm = rec[j]
        return adm and (v + alpha * rho) % P == E

    def combine(js):
        lam = lagrange_at_zero([z[j] for j in js])
        return (
            sum(l * rec[j][0] for l, j in zip(lam, js)) % P,
            sum(l * rec[j][1] for l, j in zip(lam, js)) % P,
        )

    kept, seen, reads, phase, mismatches = [], set(), 0, "aggregate", 0
    for what, j in events:
        if what == "mismatch" or j not in rec:
            mismatches += 1
            continue
        if j in seen:
            continue
        seen.add(j)
        reads += 1
        if not opens(j) or (phase == "localization" and rec[j][2] != Xz(j)):
            continue
        kept.append(j)
        if len(kept) < kD:
            continue
        v, rho = combine(kept)
        if phase == "aggregate" and (v + alpha * rho) % P != X0:
            phase = "localization"
            kept = [x for x in kept if rec[x][2] == Xz(x)]
            continue
        return (v, rho), reads, phase, mismatches
    return None, reads, phase, mismatches


def trial(
    nD,
    kD,
    fD,
    r,
    u,
    rng,
    kinds=("E", "open", "pop", "cancel"),
    n_faulty=None,
    cancel_first=False,
    p_mismatch=0.25,
):
    fmt = rng.choice(("diff", "snap"))
    ts, ta = rng.randint(2, 4), rng.randint(2, 4)
    alpha = rng.randrange(1, P)
    i = rng.randrange(1, 10**6)
    As, Ms, Aa, Ma = (
        [[rng.randrange(P) for _ in range(t)] for _ in range(kD)]
        for t in (ts, ts, ta, ta)
    )
    z = list(range(1, nD + 1))

    def correct(j):
        if fmt == "diff":
            return (
                (bev(Aa, z[j], i) - bev(As, z[j], i)) % P,
                (bev(Ma, z[j], i) - bev(Ms, z[j], i)) % P,
            )
        return (bev(Aa, z[j], i), bev(Ma, z[j], i))

    if fmt == "diff":
        target = (
            (bev(Aa, 0, i) - bev(As, 0, i)) % P,
            (bev(Ma, 0, i) - bev(Ms, 0, i)) % P,
        )
    else:
        target = (bev(Aa, 0, i), bev(Ma, 0, i))
    X0 = (target[0] + alpha * target[1]) % P

    def Xz(j):
        v, rho = correct(j)
        return (v + alpha * rho) % P

    n_faulty = fD if n_faulty is None else n_faulty
    admitted = sorted(rng.sample(range(nD), r))
    faulty = rng.sample(admitted, n_faulty)
    kind = {}
    pool = list(kinds)
    if "cancel" in pool and n_faulty >= 2 and (cancel_first or rng.random() < 0.5):
        kind[faulty[0]] = kind[faulty[1]] = "cancel"
    for j in faulty:
        kind.setdefault(j, rng.choice([k for k in pool if k != "cancel"] or ["E"]))
    valid = [j for j in admitted if j not in kind]
    unavailable = set(rng.sample(valid, u))
    answered = [j for j in admitted if j not in unavailable]
    rng.shuffle(answered)
    pair = [j for j in faulty if kind[j] == "cancel"]
    if cancel_first and pair:
        answered = pair + [j for j in answered if j not in pair]

    rec = {}
    for j in admitted:
        v, rho = correct(j)
        rec[j] = [v, rho, (v + alpha * rho) % P, kind.get(j) != "pop"]
        if kind.get(j) == "E":
            rec[j][0] = (v + rng.randrange(1, P)) % P
            rec[j][2] = (rec[j][0] + alpha * rho) % P
        elif kind.get(j) == "open":
            rec[j][0] = (v + rng.randrange(1, P)) % P
    if pair:
        kept_order = [
            j
            for j in answered
            if rec[j][3]
            and (rec[j][0] + alpha * rec[j][1]) % P == rec[j][2]
            or j in pair
        ]
        first = kept_order[:kD]
        o1 = rng.randrange(1, P)
        if all(j in first for j in pair):
            lam = dict(zip(first, lagrange_at_zero([z[j] for j in first])))
            o2 = (-lam[pair[0]] * o1 * pow(lam[pair[1]], P - 2, P)) % P
        else:
            o2 = rng.randrange(1, P)
        for j, o in zip(pair, (o1, o2)):
            rec[j][0] = (rec[j][0] + o) % P
            rec[j][2] = (rec[j][0] + alpha * rec[j][1]) % P

    events = [("ok", j) for j in answered]
    for j in answered:
        if rng.random() < p_mismatch:
            events.insert(rng.randint(0, events.index(("ok", j))), ("mismatch", j))
    pair, reads, phase, mismatches = recover(rec, events, kD, alpha, X0, Xz, z)
    return pair is not None, pair == target, reads, phase, mismatches


def campaign(seed=2027, trials=100):
    rng = random.Random(seed)
    rows, ok = [], True
    for nD, kD, fD in (
        (4, 2, 1),
        (5, 2, 1),
        (7, 3, 2),
        (8, 3, 2),
        (10, 4, 3),
        (13, 5, 4),
    ):
        for r in (nD - fD, nD):
            u = r - fD - kD
            res = [trial(nD, kD, fD, r, u, rng) for _ in range(trials)]
            fin = sum(f for f, c, _, _, _ in res)
            cor = sum(c for _, c, _, _, _ in res)
            mx = max(rd for _, _, rd, _, _ in res)
            loc = sum(f and ph == "localization" for f, _, _, ph, _ in res)
            mm = sum(m for _, _, _, _, m in res)
            neg = [
                trial(nD, kD, fD, r, u + 1, rng, kinds=("E", "open", "pop"))
                for _ in range(trials)
            ]
            nfin = sum(f for f, _, _, _, _ in neg)
            nwrong = sum(f and not c for f, c, _, _, _ in neg)
            rows.append(((nD, kD, fD), r, u, trials, cor, mx, loc, nfin, nwrong, mm))
            ok &= fin == cor == trials and mx <= kD + fD and nfin == 0 and nwrong == 0
    return ok, rows


def canceling(seed=7, trials=50):
    rng = random.Random(seed)
    out = []
    for nD, kD, fD in ((7, 3, 2), (8, 3, 2)):
        res = [
            trial(
                nD, kD, fD, nD, nD - fD - kD, rng, kinds=("cancel",), cancel_first=True
            )
            for _ in range(trials)
        ]
        out.append((
            (nD, kD, fD),
            trials,
            sum(c for _, c, _, _, _ in res),
            max(rd for _, _, rd, _, _ in res),
            sum(ph == "aggregate" for _, _, _, ph, _ in res),
        ))
    return out


def table10(seed=2710):
    rng = random.Random(seed)
    rows, ok = [], True
    configs = [
        ((4, 2, 1), 30),
        ((5, 2, 1), 30),
        ((7, 3, 2), 30),
        ((8, 3, 2), 30),
        ((10, 4, 3), 20),
        ((7, 3, 2), 15),
        ((8, 3, 2), 15),
    ]
    for index, ((nD, kD, fD), count) in enumerate(configs):
        cancel = index >= 5
        res = []
        for _ in range(count):
            r = nD - fD
            unavailable = rng.randint(0, nD - 2 * fD - kD)
            faulty = fD if cancel else rng.randint(0, fD)
            res.append(
                trial(
                    nD,
                    kD,
                    fD,
                    r,
                    unavailable,
                    rng,
                    n_faulty=faulty,
                    kinds=("cancel",) if cancel else ("E", "open", "pop", "cancel"),
                    cancel_first=cancel,
                )
            )
        correct = sum(fin and cor for fin, cor, *_ in res)
        agg = sum(fin and phase == "aggregate" for fin, _, _, phase, _ in res)
        loc = sum(fin and phase == "localization" for fin, _, _, phase, _ in res)
        reads = max(r for _, _, r, _, _ in res)
        ok &= correct == count and reads <= kD + fD
        if cancel:
            ok &= agg == count and reads == kD
        rows.append(((nD, kD, fD), cancel, count, correct, agg, loc, reads))
    return ok, rows
