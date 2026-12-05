import copy


from field import (
    P,
    inv,
    padd,
    pscale,
    psub,
    pmul,
    peval,
    pad,
    Pi,
    interpolate,
    lagrange_at_zero,
    bzero,
    bev,
    brow,
    outer,
    badd,
    bscale,
)
from lifecycle import by_name, children, E_per, E_cum, linked


class Run:
    def __init__(self, cfg, nD, kD, alpha):
        self.cfg, self.nD, self.kD, self.alpha = cfg, nD, kD, alpha
        self.z = list(range(1, nD + 1))
        self.bn = by_name(cfg)

    def fresh(self, rng):
        kD, nD = self.kD, self.nD
        r = lambda n: [rng.randrange(P) for _ in range(n)]
        R = {
            "s": rng.randrange(P),
            "r0": rng.randrange(P),
            "ownA": r(kD - 1),
            "ownM": r(kD - 1),
        }
        for st in self.cfg:
            n = st["name"]
            if st["parent"] is not None:
                for j in range(nD):
                    R[("V", n, j)] = r(kD - 1)
                    R[("Vm", n, j)] = r(kD - 1)
            for l in range(1, st["t"]):
                for d in st["Q"]:
                    R[("U", n, l, d)] = r(kD)
                    R[("Um", n, l, d)] = r(kD)
        return R

    def execute(self, R, initial=None):
        kD, nD, z = self.kD, self.nD, self.z
        X = {} if initial is None else dict(initial)
        for st in self.cfg:
            n, t = st["name"], st["t"]
            A, M, V, Vm = bzero(kD, t), bzero(kD, t), {}, {}
            if st["parent"] is None:
                c0A, c0M = [R["s"]] + R["ownA"], [R["r0"]] + R["ownM"]
            else:
                par = X[st["parent"]]
                sA = [par["A"][k][0] for k in range(kD)]
                sM = [par["M"][k][0] for k in range(kD)]
                for j in range(nD):
                    V[j] = [peval(sA, z[j])] + R[("V", n, j)]
                    Vm[j] = [peval(sM, z[j])] + R[("Vm", n, j)]
                lam = lagrange_at_zero([z[j] for j in st["S"]])
                c0A, c0M = [0] * kD, [0] * kD
                for m, j in enumerate(st["S"]):
                    c0A = padd(c0A, pscale(V[j], lam[m]))
                    c0M = padd(c0M, pscale(Vm[j], lam[m]))
            for k in range(kD):
                A[k][0], M[k][0] = c0A[k], c0M[k]
            for l in range(1, t):
                for d in st["Q"]:
                    for k in range(kD):
                        A[k][l] = (A[k][l] + R[("U", n, l, d)][k]) % P
                        M[k][l] = (M[k][l] + R[("Um", n, l, d)][k]) % P
            X[n] = dict(A=A, M=M, V=V, Vm=Vm)
        return X

    def view(self, R, X, disclosed=None):
        kD, nD, z, a = self.kD, self.nD, self.z, self.alpha
        v = {}
        for st in self.cfg:
            n, t = st["name"], st["t"]
            A, M, V, Vm = X[n]["A"], X[n]["M"], X[n]["V"], X[n]["Vm"]
            live = st["status"] != "interrupted"
            if live:
                for k in range(kD):
                    for l in range(t):
                        v[("C", n, k, l)] = (A[k][l] + a * M[k][l]) % P
            if st["parent"] is not None:
                for j in range(nD):
                    for k in range(kD):
                        v[("CV", n, j, k)] = (V[j][k] + a * Vm[j][k]) % P
            for l in range(1, t):
                for d in st["Q"]:
                    for k in range(kD):
                        v[("CU", n, l, d, k)] = (
                            R[("U", n, l, d)][k] + a * R[("Um", n, l, d)][k]
                        ) % P
            if live:
                for u in st["D"]:
                    ra, rm = brow(A, z[u]), brow(M, z[u])
                    for l in range(t):
                        v[("rowA", n, u, l)], v[("rowM", n, u, l)] = ra[l], rm[l]
            for u in st["C"]:
                if st["parent"] is not None:
                    for j in range(nD):
                        v[("sV", n, j, u)] = peval(V[j], z[u])
                        v[("sVm", n, j, u)] = peval(Vm[j], z[u])
                    for k in range(kD):
                        v[("oV", n, u, k)], v[("oVm", n, u, k)] = V[u][k], Vm[u][k]
                for l in range(1, t):
                    for d in st["Q"]:
                        v[("sU", n, l, d, u)] = peval(R[("U", n, l, d)], z[u])
                        v[("sUm", n, l, d, u)] = peval(R[("Um", n, l, d)], z[u])
                    if u in st["Q"]:
                        for k in range(kD):
                            v[("oU", n, l, u, k)] = R[("U", n, l, u)][k]
                            v[("oUm", n, l, u, k)] = R[("Um", n, l, u)][k]
            if live:
                for i in st["Pexp"]:
                    for j in range(nD):
                        v[("pA", n, j, i)], v[("pM", n, j, i)] = (
                            bev(A, z[j], i),
                            bev(M, z[j], i),
                        )
                if st["parent"] is not None:
                    pa, pm = X[st["parent"]]["A"], X[st["parent"]]["M"]
                    for i in st["O"]:
                        for j in range(nD):
                            if st["fmt"] == "diff":
                                v[("recA", n, j, i)] = (
                                    bev(A, z[j], i) - bev(pa, z[j], i)
                                ) % P
                                v[("recM", n, j, i)] = (
                                    bev(M, z[j], i) - bev(pm, z[j], i)
                                ) % P
                            else:
                                v[("recA", n, j, i)], v[("recM", n, j, i)] = (
                                    bev(A, z[j], i),
                                    bev(M, z[j], i),
                                )
        if disclosed is not None:
            if not isinstance(disclosed, dict):
                disclosed = {disclosed: set(range(nD))}
            for n, dealers in disclosed.items():
                A, M = X[n]["A"], X[n]["M"]
                for u in sorted(dealers):
                    ra, rm = brow(A, z[u]), brow(M, z[u])
                    for l in range(len(ra)):
                        v[("finA", n, u, l)], v[("finM", n, u, l)] = ra[l], rm[l]
        return v

    def family(self, delta, policy):
        cfg, kD, z = self.cfg, self.kD, self.z
        J, j0 = {}, {}
        if policy == "static":
            Dall = sorted(set().union(*[set(st["D"]) for st in cfg]))
            Pall = sorted(set().union(*[set(st["Pexp"]) for st in cfg]))
            for st in cfg:
                n = st["name"]
                j0[n] = pad(pscale(Pi([z[u] for u in Dall]), delta), kD)
                J[n] = (
                    None
                    if st["status"] == "interrupted"
                    else outer(j0[n], Pi(Pall), kD, st["t"])
                )
            return J, j0
        for st in cfg:
            n, t = st["name"], st["t"]
            linkpol = policy in ("per", "nosource")
            if policy == "norows":
                rows = (
                    set(st["D"])
                    if st["status"] in ("init", "committed", "interrupted")
                    else set(self.bn[st["parent"]]["D"])
                )
            elif st["status"] in ("init", "committed"):
                rows = linked(cfg, st) if linkpol else set(st["D"])
            elif st["status"] == "aborted" and st["fmt"] == "diff" and linkpol:
                rows = linked(cfg, self.bn[st["parent"]])
            else:
                rows = set(st["D"])
            j0[n] = pad(pscale(Pi([z[u] for u in sorted(rows)]), delta), kD)
            if st["status"] == "interrupted":
                J[n] = None
            elif st["status"] in ("init", "committed"):
                if policy == "cum":
                    E = E_cum(cfg, st)
                elif policy == "nosource":
                    E = E_per(cfg, st, charge_committed_source=False)
                else:
                    E = E_per(cfg, st)
                J[n] = outer(j0[n], Pi(sorted(E)), kD, t)
            else:
                own = sorted(set(st["Pexp"]) | set(st["O"]))
                if policy in ("cum", "unlinked") or st["fmt"] == "snap":
                    J[n] = outer(j0[n], Pi(own), kD, t)
                else:
                    par = self.bn[st["parent"]]
                    Epar = sorted(
                        E_per(cfg, par, charge_committed_source=(policy != "nosource"))
                    )
                    PE = Pi(Epar)
                    nodes = [0] + own
                    Ra = interpolate(nodes, [peval(PE, y) for y in nodes])
                    J[n] = outer(j0[n], Ra, kD, t)
        return J, j0

    def unforgeability_family(self, gamma, star, istar, policy, expo=None, naive=False):
        cfg, kD, z = self.cfg, self.kD, self.z
        st = self.bn[star]
        E = E_cum(cfg, st) if policy == "cum" else E_per(cfg, st)
        assert istar not in E and len(E) <= st["t"] - 2
        fx = pmul([0, 1], Pi(sorted(E)))
        fx = pscale(fx, gamma * inv(peval(fx, istar)) % P)
        J = {s["name"]: None for s in cfg}
        j0 = {s["name"]: [0] * kD for s in cfg}
        use = None if naive else expo
        if policy == "cum":
            rows = set(st["D"]) if use is None else set(use[star])
        else:
            rows = linked(cfg, st, use)
        dz = pad(Pi([z[u] for u in sorted(rows)]), kD)
        J[star] = outer(dz, fx, kD, st["t"])
        if policy == "per":
            for ch in children(cfg, star):
                if ch["status"] == "aborted" and ch["fmt"] == "diff":
                    nodes = [0] + sorted(set(ch["Pexp"]) | set(ch["O"]))
                    J[ch["name"]] = outer(
                        dz,
                        interpolate(nodes, [peval(fx, y) for y in nodes]),
                        kD,
                        ch["t"],
                    )
        return J, j0

    def realize(self, R, J, j0, delta, expo=None):
        cfg, kD, nD, z = self.cfg, self.kD, self.nD, self.z
        ia = inv(self.alpha)
        R2 = copy.deepcopy(R)
        for st in cfg:
            n, t = st["name"], st["t"]
            if st["parent"] is None:
                R2["s"] = (R2["s"] + j0[n][0]) % P
                R2["r0"] = (R2["r0"] - j0[n][0] * ia) % P
                for k in range(1, kD):
                    R2["ownA"][k - 1] = (R2["ownA"][k - 1] + j0[n][k]) % P
                    R2["ownM"][k - 1] = (R2["ownM"][k - 1] - j0[n][k] * ia) % P
            else:
                PiC = Pi(sorted(z[u] for u in st["C"]))
                S = st["S"]
                lam = lagrange_at_zero([z[j] for j in S])
                h = min(j for j in S if j not in st["C"])
                for d in range(nD):
                    if d in st["C"]:
                        continue
                    W = pscale(PiC, peval(j0[st["parent"]], z[d]))
                    if st["status"] != "interrupted" and d == h:
                        W = padd(
                            W,
                            pscale(
                                psub(j0[n], pscale(PiC, delta)), inv(lam[S.index(h)])
                            ),
                        )
                    W = pad(W, kD)
                    assert W[0] == peval(j0[st["parent"]], z[d])
                    for k in range(1, kD):
                        R2[("V", n, d)][k - 1] = (R2[("V", n, d)][k - 1] + W[k]) % P
                        R2[("Vm", n, d)][k - 1] = (
                            R2[("Vm", n, d)][k - 1] - W[k] * ia
                        ) % P
            if J[n] is not None and t > 1:
                seen = st["D"] if expo is None else expo[n]
                hp = min(d for d in st["Q"] if d not in seen)
                for l in range(1, t):
                    for k in range(kD):
                        R2[("U", n, l, hp)][k] = (
                            R2[("U", n, l, hp)][k] + J[n][k][l]
                        ) % P
                        R2[("Um", n, l, hp)][k] = (
                            R2[("Um", n, l, hp)][k] - J[n][k][l] * ia
                        ) % P
        return R2

    def check_secrecy(self, rng, delta, policy):
        R = self.fresh(rng)
        X = self.execute(R)
        v = self.view(R, X)
        J, j0 = self.family(delta, policy)
        R2 = self.realize(R, J, j0, delta)
        X2 = self.execute(R2)
        v2 = self.view(R2, X2)
        ia = inv(self.alpha)
        for st in self.cfg:
            n = st["name"]
            if J[n] is None:
                continue
            assert X2[n]["A"] == badd(X[n]["A"], J[n]), ("state", n)
            assert X2[n]["M"] == badd(X[n]["M"], bscale(J[n], (-ia) % P)), ("mask", n)
        assert R2["s"] == (R["s"] + delta) % P
        Jm, j0m = self.family((-delta) % P, policy)
        assert self.realize(R2, Jm, j0m, (-delta) % P) == R
        return sorted({k[0] for k in v if v[k] != v2[k]})

    def check_unforgeability(
        self, rng, gamma, star, istar, policy, disc=None, naive=False
    ):
        final = [s for s in self.cfg if s["status"] in ("init", "committed")][-1][
            "name"
        ]
        if disc is None:
            disc = {final: set(range(self.nD))}
        expo = {s["name"]: set(s["D"]) | set(disc.get(s["name"], ())) for s in self.cfg}
        R = self.fresh(rng)
        X = self.execute(R)
        v = self.view(R, X, disc)
        J, j0 = self.unforgeability_family(gamma, star, istar, policy, expo, naive)
        R2 = self.realize(R, J, j0, 0, None if naive else expo)
        X2 = self.execute(R2)
        v2 = self.view(R2, X2, disc)
        assert R2["s"] == R["s"]
        assert (
            bev(X2[star]["A"], 0, istar) - bev(X[star]["A"], 0, istar)
        ) % P == gamma % P
        return sorted({k[0] for k in v if v[k] != v2[k]})
