from field import P, inv, lagrange_at_zero


def add(*es):
    r = {}
    for e in es:
        for k, v in e.items():
            w = (r.get(k, 0) + v) % P
            if w:
                r[k] = w
            elif k in r:
                del r[k]
    return r


def scale(e, c):
    c %= P
    return {k: v * c % P for k, v in e.items()} if c else {}


def sub(a, b):
    return add(a, scale(b, P - 1))


class Span:
    def __init__(self):
        self.piv = {}

    def reduce(self, r):
        r = dict(r)
        while r:
            pv = min(r)
            if pv not in self.piv:
                return r
            r = add(r, scale(self.piv[pv], P - r[pv]))
        return r

    def insert(self, r):
        r = self.reduce(r)
        if r:
            pv = min(r)
            self.piv[pv] = scale(r, inv(r[pv]))

    def contains(self, t):
        return not self.reduce(t)


class Model:
    def __init__(self, nD, kD):
        self.nD, self.kD = nD, kD
        self.z = list(range(1, nD + 1))
        self.nv = 1
        self.s = {0: 1}
        self.A, self.t, self.V, self.U, self.obs = {}, {}, {}, {}, []

    def new(self):
        self.nv += 1
        return {self.nv - 1: 1}

    def root(self, n, t, Q=None):
        Q = list(range(self.nD)) if Q is None else Q
        A = [[None] * t for _ in range(self.kD)]
        for k in range(self.kD):
            A[k][0] = self.s if k == 0 else self.new()
        self._joint(n, A, t, Q)
        self.A[n], self.t[n] = A, t

    def _joint(self, n, A, t, Q):
        for l in range(1, t):
            for d in Q:
                self.U[(n, l, d)] = [self.new() for _ in range(self.kD)]
            for k in range(self.kD):
                A[k][l] = add(*[self.U[(n, l, d)][k] for d in Q])

    def transition(self, src, n, t, S=None, Q=None):
        kD, nD, z = self.kD, self.nD, self.z
        S = list(range(kD)) if S is None else S
        Q = list(range(nD)) if Q is None else Q
        A0 = self.A[src]
        lam = lagrange_at_zero([z[j] for j in S])
        A = [[None] * t for _ in range(kD)]
        for j in range(nD):
            c0 = add(*[scale(A0[k][0], pow(z[j], k, P)) for k in range(kD)])
            self.V[(n, j)] = [c0] + [self.new() for _ in range(1, kD)]
        for k in range(kD):
            A[k][0] = add(*[scale(self.V[(n, j)][k], lam[m]) for m, j in enumerate(S)])
        self._joint(n, A, t, Q)
        self.A[n], self.t[n] = A, t

    def ev(self, n, zv, xv):
        A = self.A[n]
        return add(*[
            scale(A[k][l], pow(zv, k, P) * pow(xv, l, P))
            for k in range(self.kD)
            for l in range(self.t[n])
        ])

    def pev(self, poly, zv):
        return add(*[scale(c, pow(zv, k, P)) for k, c in enumerate(poly)])

    def see(self, e):
        self.obs.append(e)

    def row(self, n, u):
        for l in range(self.t[n]):
            self.see(
                add(*[
                    scale(self.A[n][k][l], pow(self.z[u], k, P)) for k in range(self.kD)
                ])
            )

    def run_exposure(self, n, u):
        for j in range(self.nD):
            if (n, j) in self.V:
                self.see(self.pev(self.V[(n, j)], self.z[u]))
        for (m, l, d), poly in self.U.items():
            if m == n:
                self.see(self.pev(poly, self.z[u]))
        if (n, u) in self.V:
            for c in self.V[(n, u)][1:]:
                self.see(c)
        for (m, l, d), poly in self.U.items():
            if m == n and d == u:
                for c in poly:
                    self.see(c)

    def opened(self, n, d, w):
        self.see(self.pev(self.V[(n, d)], self.z[w]))

    def partials(self, n, i, dealers=None):
        for j in range(self.nD) if dealers is None else dealers:
            self.see(self.ev(n, self.z[j], i))

    def share(self, n, i):
        self.see(self.ev(n, 0, i))

    def difference_records(self, src, n, i):
        for j in range(self.nD):
            self.see(sub(self.ev(n, self.z[j], i), self.ev(src, self.z[j], i)))

    def snapshot_records(self, n, i):
        self.partials(n, i)

    def determines(self, target):
        sp = Span()
        for r in self.obs:
            sp.insert(r)
        return sp.contains(target)


def from_cfg(cfg, nD, kD):
    M = Model(nD, kD)
    for st in cfg:
        if st["parent"] is None:
            M.root(st["name"], st["t"], st["Q"])
        else:
            M.transition(st["parent"], st["name"], st["t"], st["S"], st["Q"])
    for st in cfg:
        n, live = st["name"], st["status"] != "interrupted"
        if live:
            for u in st["D"]:
                M.row(n, u)
        for u in st["C"]:
            M.run_exposure(n, u)
        if live:
            for i in st["Pexp"]:
                M.partials(n, i)
            if st["parent"] is not None:
                for i in st["O"]:
                    if st["fmt"] == "diff":
                        M.difference_records(st["parent"], n, i)
                    else:
                        M.snapshot_records(n, i)
    return M
