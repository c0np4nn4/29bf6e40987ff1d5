P = 2**61 - 1


def inv(a):
    return pow(a % P, P - 2, P)


def padd(a, b):
    n = max(len(a), len(b))
    return [
        ((a[i] if i < len(a) else 0) + (b[i] if i < len(b) else 0)) % P
        for i in range(n)
    ]


def pscale(a, c):
    return [(x * c) % P for x in a]


def psub(a, b):
    return padd(a, pscale(b, P - 1))


def pmul(a, b):
    r = [0] * (len(a) + len(b) - 1)
    for i, x in enumerate(a):
        if x:
            for j, y in enumerate(b):
                r[i + j] = (r[i + j] + x * y) % P
    return r


def peval(a, x):
    r = 0
    for c in reversed(a):
        r = (r * x + c) % P
    return r


def pad(a, n):
    assert all(c == 0 for c in a[n:]), "degree overflow"
    return (list(a) + [0] * n)[:n]


def Pi(roots):
    r = [1]
    for u in roots:
        r = pscale(pmul(r, [(-u) % P, 1]), inv(-u))
    return r


def interpolate(nodes, values):
    out = [0]
    for y, v in zip(nodes, values):
        num, den = [1], 1
        for w in nodes:
            if w != y:
                num = pmul(num, [(-w) % P, 1])
                den = den * (y - w) % P
        out = padd(out, pscale(num, v * inv(den) % P))
    return out


def lagrange_at_zero(xs):
    lam = []
    for j, xj in enumerate(xs):
        num, den = 1, 1
        for m, xm in enumerate(xs):
            if m != j:
                num = num * (-xm) % P
                den = den * (xj - xm) % P
        lam.append(num * inv(den) % P)
    return lam


def bzero(kD, t):
    return [[0] * t for _ in range(kD)]


def bev(B, zv, xv):
    return peval([peval(row, xv) for row in B], zv)


def brow(B, zv):
    return [
        sum(B[k][l] * pow(zv, k, P) for k in range(len(B))) % P
        for l in range(len(B[0]))
    ]


def bcol(B, xv):
    return [
        sum(B[k][l] * pow(xv, l, P) for l in range(len(B[0]))) % P
        for k in range(len(B))
    ]


def outer(pz, px, kD, t):
    pz, px = pad(pz, kD), pad(px, t)
    return [[pz[k] * px[l] % P for l in range(t)] for k in range(kD)]


def badd(A, B):
    return [[(A[k][l] + B[k][l]) % P for l in range(len(A[0]))] for k in range(len(A))]


def bscale(A, c):
    return [[A[k][l] * c % P for l in range(len(A[0]))] for k in range(len(A))]
