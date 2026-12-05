def children(cfg, name):
    return [s for s in cfg if s["parent"] == name]


def by_name(cfg):
    return {s["name"]: s for s in cfg}


def sample(
    rng,
    nD,
    kD,
    fD,
    N=12,
    L=3,
    retained=False,
    max_ab=3,
    tmin=2,
    tmax=5,
    omax=3,
    pmax=2,
    fmts=("diff", "snap"),
    interrupted=True,
    delta=None,
):
    if not (0 <= fD < kD and nD >= 2 * fD + kD):
        raise ValueError("committee violates (P1) or (P2)")
    delta = rng.randint(0, pmax) if delta is None else delta
    if not 0 <= delta <= N:
        raise ValueError("invalid participant exposure budget")
    pmax = delta
    ids = list(range(1, N + 1))

    def dsub(pool, maxk):
        pool = sorted(pool)
        return set(rng.sample(pool, rng.randint(0, min(maxk, len(pool)))))

    def psub(pool, lo, hi):
        pool = sorted(pool)
        return set(rng.sample(pool, rng.randint(lo, min(hi, len(pool)))))

    def gen_sets(c):
        q = [d for d in range(nD) if d not in c or rng.random() < 0.7]
        return sorted(q)[:kD], sorted(q)

    cfg = []
    cur = dict(
        name="c0",
        parent=None,
        t=rng.randint(tmin, tmax),
        status="init",
        fmt=None,
        D=dsub(range(nD), fD),
        C=set(),
        Pexp=psub(ids, 0, pmax),
        O=set(),
        S=None,
        Q=sorted(range(nD)),
        retained=set(),
    )
    cfg.append(cur)
    for e in range(1, L + 1):
        src = cur
        for a in range(rng.randint(0, max_ab)):
            kind = (
                "aborted" if (not interrupted or rng.random() < 0.8) else "interrupted"
            )
            Da = dsub(src["D"], fD)
            c = dsub(Da, fD)
            keep = set()
            if retained and kind == "aborted":
                keep = dsub(set(range(nD)) - src["D"], max(fD - len(Da), 0))
            S, Q = gen_sets(c)
            st = dict(
                name=f"c{e - 1}a{a}",
                parent=src["name"],
                t=rng.randint(tmin, tmax + 1),
                status=kind,
                fmt=rng.choice(fmts),
                D=Da | keep,
                C=c,
                Pexp=psub(src["Pexp"], 0, pmax),
                O=psub(ids, 0, omax) if kind == "aborted" else set(),
                S=S,
                Q=Q,
                retained=keep,
            )
            if kind == "interrupted":
                st["D"] = set(c)
                st["Pexp"] = set()
            cfg.append(st)
        nd = dsub(range(nD), fD)
        c = dsub(src["D"] & nd, fD)
        S, Q = gen_sets(c)
        staged = psub(src["Pexp"], 0, pmax)
        cur = dict(
            name=f"c{e}",
            parent=src["name"],
            t=rng.randint(tmin, tmax),
            status="committed",
            fmt=rng.choice(fmts),
            D=nd,
            C=c,
            Pexp=staged | psub(set(ids) - staged, 0, pmax - len(staged)),
            O=psub(ids, 0, omax),
            S=S,
            Q=Q,
            retained=set(),
        )
        cfg.append(cur)
    for st in cfg:
        st["delta"] = delta
    return cfg


def E_per(cfg, st, charge_committed_source=True, charge_target=True):
    E = set(st["Pexp"])
    if charge_target:
        E |= set(st["O"])
    if charge_committed_source:
        for ch in children(cfg, st["name"]):
            if ch["status"] == "committed" and ch["fmt"] == "diff":
                E |= set(ch["O"])
    return E


def E_cum(cfg, st):
    E = E_per(cfg, st)
    for ch in children(cfg, st["name"]):
        if ch["status"] == "aborted" and ch["fmt"] == "diff":
            E |= set(ch["O"])
    return E


def dealer_budget(cfg, kD, fD):
    return all(len(st["D"]) <= fD < kD for st in cfg)


def candidate_budget(cfg):
    return all(
        len(set(st["Pexp"]) | set(st["O"])) < st["t"]
        for st in cfg
        if st["status"] == "aborted"
    )


def main_budget(cfg, Efun):
    return all(
        len(Efun(cfg, st)) < st["t"]
        for st in cfg
        if st["status"] in ("init", "committed")
    )


def algebraic_per(cfg):
    return main_budget(cfg, E_per) and candidate_budget(cfg)


def algebraic_cum(cfg):
    return main_budget(cfg, E_cum) and candidate_budget(cfg)


def release_rule(cfg, policy, candidate=True, committed_source=True, incoming=True):
    if not cfg or policy not in ("per", "cum"):
        return False
    delta = cfg[0]["delta"]
    if delta < 0 or any(s["delta"] != delta or len(s["Pexp"]) > delta for s in cfg):
        return False
    if cfg[0]["parent"] is not None or not delta < cfg[0]["t"]:
        return False
    bn, charged = by_name(cfg), {}
    for st in cfg[1:]:
        par = bn[st["parent"]]
        if candidate and not delta + len(st["O"]) < st["t"]:
            return False
        if st["status"] == "interrupted":
            if st["O"]:
                return False
            continue
        if st["fmt"] != "diff":
            continue
        source = (set(par["O"]) if incoming else set()) | set(st["O"])
        if policy == "cum":
            source |= charged.get(par["name"], set())
        if (committed_source or st["status"] != "committed") and not delta + len(
            source
        ) < par["t"]:
            return False
        if policy == "cum":
            charged.setdefault(par["name"], set()).update(st["O"])
    return True


def admissible_per(cfg):
    return release_rule(cfg, "per")


def admissible_cum(cfg):
    return release_rule(cfg, "cum")


def erasure_order(cfg):
    bn = by_name(cfg)
    return all(
        set(st["D"]) <= set(bn[st["parent"]]["D"])
        for st in cfg
        if st["status"] in ("aborted", "interrupted")
    )


def linked(cfg, st, expo=None):
    get = (lambda s: set(s["D"])) if expo is None else (lambda s: set(expo[s["name"]]))
    L = get(st)
    for ch in children(cfg, st["name"]):
        if ch["status"] == "aborted" and ch["fmt"] == "diff":
            L |= get(ch)
    return L


def link_bounded(cfg, kD):
    return all(
        len(linked(cfg, st)) < kD for st in cfg if st["status"] in ("init", "committed")
    )


def order_respecting(cfg):
    bn = by_name(cfg)
    return all(
        set(st["D"]) <= set(bn[st["parent"]]["D"])
        for st in cfg
        if st["status"] == "aborted" and st["fmt"] == "diff"
    )


def disclosure(rng, cfg, nD, p_keep=0.6, p_lag=0.3):
    last = [s for s in cfg if s["status"] in ("init", "committed")][-1]["name"]
    disc = {}
    for st in cfg:
        n = st["name"]
        if n == last:
            disc[n] = set(range(nD))
        elif st["status"] == "aborted" and rng.random() < p_keep:
            disc[n] = set(rng.sample(range(nD), rng.randint(1, nD)))
        elif st["status"] in ("init", "committed") and rng.random() < p_lag:
            disc[n] = set(rng.sample(range(nD), rng.randint(1, 2)))
        else:
            disc[n] = set()
    return disc


def plus_sets(cfg, disc):
    return {st["name"]: set(st["D"]) | set(disc.get(st["name"], ())) for st in cfg}


def no_candidate_budget(cfg):
    return release_rule(cfg, "per", candidate=False)


def no_source_charge(cfg):
    return release_rule(cfg, "per", committed_source=False)


def no_target_charge(cfg):
    return release_rule(cfg, "per", incoming=False)
