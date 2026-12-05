from field import P, bev, lagrange_at_zero


def commitments(state, alpha):
    return [
        [(a + alpha * m) % P for a, m in zip(ar, mr)]
        for ar, mr in zip(state["A"], state["M"])
    ]


def verified_combine(parts, kD, nD, alpha, expected, target):
    good = {}
    for j, v, rho in parts:
        if type(j) is not int or not 0 <= j < nD or j in good:
            continue
        if not (0 <= v < P and 0 <= rho < P) or (v + alpha * rho) % P != expected(j):
            continue
        good[j] = (v, rho)
        if len(good) == kD:
            weights = lagrange_at_zero([j + 1 for j in good])
            pair = tuple(
                sum(w * p[c] for w, p in zip(weights, good.values())) % P
                for c in (0, 1)
            )
            if (pair[0] + alpha * pair[1]) % P != target:
                raise ValueError("aggregate commitment mismatch")
            return pair
    raise ValueError("insufficient distinct valid partials")


def reconstruct(shares, t, C, alpha):
    good = {}
    for i, v, rho in shares:
        if (
            type(i) is int
            and 0 < i < P
            and i not in good
            and 0 <= v < P
            and 0 <= rho < P
        ):
            if (v + alpha * rho) % P == bev(C, 0, i):
                good[i] = (v, rho)
        if len(good) == t:
            weights = lagrange_at_zero(list(good))
            return tuple(
                sum(w * p[c] for w, p in zip(weights, good.values())) % P
                for c in (0, 1)
            )
    raise ValueError("insufficient valid participant shares")


class Registry:
    def __init__(self, source):
        self.source, self.clock = source, 0
        self.entries, self.used_keys = {}, set()

    def tick(self, now):
        if now < self.clock:
            raise ValueError("clock rollback")
        self.clock = now
        for i in list(self.entries):
            e = self.entries[i]
            if e["status"] == "pending" and now >= e["deadline"]:
                if e["previous"] is None:
                    del self.entries[i]
                else:
                    self.entries[i] = e["previous"]

    def begin(self, i, key, source, deadline, authenticated=True, reissue=False):
        if not authenticated or type(i) is not int or not 0 < i < P:
            return "UNAUTHORIZED"
        if (
            source != self.source
            or deadline <= self.clock
            or not key
            or key in self.used_keys
        ):
            return "REFUSED"
        old = self.entries.get(i)
        if (old is not None and (not reissue or old["status"] != "issued")) or (
            reissue and old is None
        ):
            return "ID_IN_USE"
        self.used_keys.add(key)
        self.entries[i] = dict(
            status="pending", source=source, key=key, deadline=deadline, previous=old
        )
        return "OK"

    def finish(self, i, source, pair, alpha, commitment):
        e = self.entries.get(i)
        if (
            e is None
            or e["status"] != "pending"
            or source != self.source
            or source != e["source"]
        ):
            return "NOT_PENDING"
        if (pair[0] + alpha * pair[1]) % P != commitment:
            return "INVALID_SHARE"
        self.entries[i] = dict(status="issued", source=source, key=e["key"])
        return "OK"

    def has_pending(self, source):
        return any(
            e["status"] == "pending" and e["source"] == source
            for e in self.entries.values()
        )

    def advance(self, source):
        if self.has_pending(self.source):
            raise ValueError("pending issuance blocks transition")
        self.source = source


def catch_up(person, chain, fetch):
    pending = [
        a
        for a in chain
        if a["status"] == "committed" and a["epoch"] > person.disk["epoch"]
    ]
    start = max((j for j, a in enumerate(pending) if a["fmt"] == "snap"), default=0)
    applied = []
    for a in pending[start:]:
        pair = fetch(a)
        if not person.stage(
            a["name"], a["parent"], a["name"], a["epoch"], a["fmt"], *pair
        ):
            raise ValueError("invalid recovered token")
        if person.on_commit(a["name"]) != "OK":
            raise ValueError("inapplicable committed chain")
        applied.append(a["name"])
    return applied


class GenerationComplaints:
    def __init__(self, nD, fD, kD, deadline):
        self.nD, self.fD, self.kD, self.deadline = nD, fD, kD, deadline
        self.bad, self.missing, self.answers = set(), set(), {}
        self.closed = False

    def public_check(self, dealer, valid):
        self._check(dealer)
        if not valid:
            self.bad.add(dealer)

    def _check(self, dealer):
        if self.closed or type(dealer) is not int or not 0 <= dealer < self.nD:
            raise ValueError("closed window or foreign dealer")

    def complain_missing(self, dealer, recipient):
        self._check(dealer)
        if not 0 <= recipient < self.nD:
            raise ValueError("foreign recipient")
        self.missing.add((dealer, recipient))

    def answer(self, dealer, recipient, ciphertext, signed, now):
        self._check(dealer)
        if (dealer, recipient) not in self.missing or not signed or now > self.deadline:
            return False
        if not isinstance(ciphertext, str):
            raise ValueError("only ciphertext handles may be posted")
        self.answers[dealer, recipient] = ciphertext
        return True

    def complain_invalid(self, dealer, valid_decryption_proof, opens_commitment):
        self._check(dealer)
        if valid_decryption_proof and not opens_commitment:
            self.bad.add(dealer)
            return "DISQUALIFIED"
        return "VOID"

    def close(self, now):
        if self.closed or now <= self.deadline:
            raise ValueError("window not ready")
        self.closed = True
        self.bad.update(d for d, r in self.missing if (d, r) not in self.answers)
        Q = [j for j in range(self.nD) if j not in self.bad]
        return (Q, Q[: self.kD]) if len(Q) >= self.nD - self.fD else ([], [])
