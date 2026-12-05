import hashlib
import random


def H(*xs):
    return hashlib.sha256(repr(xs).encode()).hexdigest()[:16]


class Ledger:
    def __init__(
        self,
        t_source,
        delta,
        O_source,
        policy="cum",
        persist_first=True,
        fmt="diff",
        nD=4,
        fD=1,
        fmt_agnostic=False,
        reservation_only=False,
        registry=None,
        source=None,
    ):
        if policy not in ("cum", "per") or fmt not in ("diff", "snap"):
            raise ValueError("unknown policy or record format")
        self.t, self.delta, self.O_source = t_source, delta, frozenset(O_source)
        self.policy, self.persist_first, self.fmt = policy, persist_first, fmt
        self.nD, self.fD = nD, fD
        self.reservation_only = reservation_only
        self.registry, self.source = registry, source
        self.fmt_agnostic = fmt_agnostic
        self.records_world = set()
        self.disk = []
        self.released_world = set()
        self.direct_world = set()
        self.candidates = 0
        self._reset()

    def _reset(self):
        self.rev, self.root, self.att, self.applied, self.released = (
            0,
            H("genesis"),
            {},
            {},
            set(),
        )

    def charged(self):
        keep = (
            (lambda a: True)
            if self.policy == "cum"
            else (lambda a: a["status"] in ("ACTIVE", "COMMITTED"))
        )
        sets = [
            a["O"]
            for a in self.att.values()
            if keep(a) and (a["fmt"] == "diff" or self.fmt_agnostic)
        ]
        return frozenset().union(*sets) if sets else frozenset()

    def active(self):
        return [nu for nu, a in self.att.items() if a["status"] == "ACTIVE"]

    def _apply(self, cmd):
        kind = cmd[0]
        if kind == "reserve":
            rev, root_old, nu, digest, t_a, O_add = cmd[1:7]
            a = self.att.get(nu)
            O_new = (a["O"] if a else frozenset()) | frozenset(O_add)
            if a is None:
                a = self.att[nu] = dict(
                    digest=digest,
                    t=t_a,
                    O=O_new,
                    status="ACTIVE",
                    serve=frozenset(cmd[7])
                    if len(cmd) > 7 and cmd[7] is not None
                    else None,
                    fmt=cmd[8] if len(cmd) > 8 and cmd[8] is not None else self.fmt,
                    acked=set(),
                    deferred=set(),
                    delivered=set(),
                )
            else:
                a["O"] = O_new
            tup = ("reserve", rev, root_old, nu, digest, tuple(sorted(O_new)), a["fmt"])
        elif kind == "defer":
            _, rev, root_old, nu, i = cmd
            a = self.att[nu]
            a["serve"] = a["serve"] - {i}
            a["deferred"].add(i)
            tup = ("defer", rev, root_old, nu, i)
        else:
            _, rev, root_old, nu = cmd
            self.att[nu]["status"] = "ABORTED" if kind == "abort" else "COMMITTED"
            tup = (kind, rev, root_old, nu)
        self.rev = rev
        state = tuple(
            (
                n,
                x["digest"],
                x["t"],
                x["fmt"],
                tuple(sorted(x["O"])),
                None if x["serve"] is None else tuple(sorted(x["serve"])),
                tuple(sorted(x["deferred"])),
                x["status"],
            )
            for n, x in sorted(self.att.items())
        )
        self.root = H(tup, state, tuple(sorted(self.charged())))
        cert = tup + (self.root,)
        self.applied[rev] = (cmd, cert)
        return cert

    def _check(self, cmd):
        if (
            not isinstance(cmd, tuple)
            or len(cmd) < 4
            or cmd[0] not in ("reserve", "defer", "abort", "commit")
        ):
            return ("INVALID_COMMAND", None)
        kind, rev, root_old, nu = cmd[0], cmd[1], cmd[2], cmd[3]
        if (
            (kind == "reserve" and len(cmd) not in (7, 8, 9))
            or (kind == "defer" and len(cmd) != 5)
            or (kind in ("abort", "commit") and len(cmd) != 4)
        ):
            return ("INVALID_COMMAND", None)
        if rev in self.applied:
            return (
                ("IDEMPOTENT", self.applied[rev][1])
                if self.applied[rev][0] == cmd
                else ("OUTDATED", None)
            )
        if rev != self.rev + 1 or root_old != self.root:
            return ("OUTDATED", None)
        if any(x["status"] == "COMMITTED" for x in self.att.values()):
            return ("CLOSED", None)
        a = self.att.get(nu)
        if kind == "reserve":
            digest, t_a, O_add = cmd[4:7]
            fmt_cmd = cmd[8] if len(cmd) > 8 else None
            serve_cmd = cmd[7] if len(cmd) > 7 else None
            from field import P

            if (
                fmt_cmd not in (None, "diff", "snap")
                or not isinstance(t_a, int)
                or t_a < 1
                or any(type(i) is not int or not 0 < i < P for i in O_add)
                or (
                    serve_cmd is not None
                    and any(type(i) is not int or not 0 < i < P for i in serve_cmd)
                )
            ):
                return ("INVALID_COMMAND", None)
            if a is not None and (
                a["digest"] != digest
                or t_a != a["t"]
                or fmt_cmd not in (None, a["fmt"])
            ):
                return ("NONCE_REUSE", None)
            if (
                a is not None
                and serve_cmd is not None
                and frozenset(serve_cmd) != a["serve"]
            ):
                return ("NONCE_REUSE", None)
            if a is not None and a["status"] != "ACTIVE":
                return ("CLOSED", None)
            if a is None and self.active():
                return ("BUSY", None)
            O_new = (a["O"] if a else frozenset()) | frozenset(O_add)
            if not self.delta + len(O_new) < t_a:
                return ("TARGET_REFUSED", None)
            fmt_a = a["fmt"] if a is not None else (fmt_cmd or self.fmt)
            if fmt_a == "diff":
                src = (
                    (self.O_source | self.charged() | O_new)
                    if self.policy == "cum"
                    else (self.O_source | O_new)
                )
                if not self.delta + len(src) < self.t:
                    return ("SOURCE_REFUSED", None)
        elif a is None or a["status"] != "ACTIVE":
            return ("CLOSED", None)
        elif kind == "defer":
            if a["serve"] is None or cmd[4] not in a["serve"]:
                return ("NOT_SERVED", None)
        elif kind == "commit":
            if self.registry is not None and self.registry.has_pending(self.source):
                return ("ISSUANCE_PENDING", None)
            if a["serve"] is None:
                return (
                    ("OK", None) if self.reservation_only else ("TOO_FEW_SERVED", None)
                )
            if not (a["serve"] - a["O"]) <= a["acked"]:
                return ("ACK_MISSING", None)
            if len(a["serve"] | a["O"]) < a["t"]:
                return ("TOO_FEW_SERVED", None)
            if any(len(self.dealers_of(nu, i)) < self.nD - self.fD for i in a["O"]):
                return ("RECORDS_MISSING", None)
        return ("OK", None)

    def precheck(self, t_a, O_planned, n_served):
        ok = self.delta + len(set(O_planned)) < t_a and n_served >= t_a
        if ok:
            self.candidates += 1
        return "OK" if ok else "PRECHECK_REFUSED"

    def deliver(self, nu, i):
        a = self.att.get(nu)
        ok = (
            a is not None
            and a["status"] == "ACTIVE"
            and a["serve"] is not None
            and i in a["serve"]
        )
        if ok:
            a["delivered"].add(i)
            self.direct_world.add((nu, i))
        return ok

    def ack(self, nu, i):
        a = self.att.get(nu)
        if (
            a is not None
            and a["status"] == "ACTIVE"
            and a["serve"] is not None
            and i in a["serve"]
            and (nu, i) in self.direct_world
        ):
            a["acked"].add(i)
            return True
        return False

    def submit(self, cmd, crash_before_persist=False, crash_after_persist=False):
        status, cert = self._check(cmd)
        if status != "OK":
            return status, cert
        if crash_before_persist:
            self.crash()
            return "CRASH", None
        if self.persist_first:
            self.disk.append(cmd)
            if crash_after_persist:
                self.crash()
                return "CRASH", None
            return "OK", self._apply(cmd)
        cert = self._apply(cmd)
        if crash_after_persist:
            self.crash()
            return "CRASH_AFTER_CERT", cert
        self.disk.append(cmd)
        return "OK", cert

    def dealers_of(self, nu, i):
        return {j for (n, r, j) in self.records_world if n == nu and r == i}

    def release(self, nu, i, cert, j=0):
        a = self.att.get(nu)
        ok = (
            isinstance(j, int)
            and not isinstance(j, bool)
            and 0 <= j < self.nD
            and cert is not None
            and cert[0] == "reserve"
            and cert[1] in self.applied
            and self.applied[cert[1]][1] == cert
            and cert[3] == nu
            and i in cert[5]
            and a is not None
            and a["status"] == "ACTIVE"
        )
        if ok:
            self.released.add((nu, i))
            self.released_world.add((nu, i))
            self.records_world.add((nu, i, j))
        return ok

    def crash(self):
        self._reset()
        for cmd in self.disk:
            self._apply(cmd)
        self.released = set(self.released_world)

    def invariants(self):
        for nu, i in self.released_world:
            assert nu in self.att and i in self.att[nu]["O"], (
                "public record for an unreserved recipient"
            )
        for nu, i in self.direct_world:
            a = self.att.get(nu)
            assert (
                a is not None
                and a["serve"] is not None
                and i in (a["serve"] | a["deferred"])
            ), "private token outside the registered set"
        if self.policy == "cum":
            sets = [a["O"] for a in self.att.values() if a["fmt"] == "diff"]
            allO = frozenset().union(*sets) if sets else frozenset()
            assert self.delta + len(self.O_source | allO) < self.t, (
                "cumulative source bound"
            )
        else:
            assert self.delta + len(self.O_source | self.charged()) < self.t, (
                "per-attempt source bound"
            )
        for a in self.att.values():
            assert self.delta + len(a["O"]) < a["t"], "candidate bound"
        assert len(self.active()) <= 1, "more than one active attempt"


def directed_tests(policy):
    out = []
    L = Ledger(t_source=8, delta=1, O_source={1, 2}, policy=policy)
    r0 = L.root
    c1 = ("reserve", 1, r0, "nu1", "digA", 8, (3, 4))
    st, cert1 = L.submit(c1)
    out.append(("first reservation {3,4}", st, "OK"))
    st, cert1b = L.submit(c1)
    out.append((
        "identical request retransmitted",
        (st, cert1b == cert1),
        ("IDEMPOTENT", True),
    ))
    out.append((
        "request on an outdated root",
        L.submit(("reserve", 2, r0, "nu1", "digA", 8, (5,)))[0],
        "OUTDATED",
    ))
    out.append((
        "same nonce, different target digest",
        L.submit(("reserve", 2, L.root, "nu1", "digB", 8, (5,)))[0],
        "NONCE_REUSE",
    ))
    ra = L.root
    sa, certa = L.submit(("reserve", 2, ra, "nu1", "digA", 8, (5,)))
    sb, _ = L.submit(("reserve", 2, ra, "nu1", "digA", 8, (6,)))
    out.append(("two competing additions on one root: first", sa, "OK"))
    out.append(("two competing additions on one root: second", sb, "OUTDATED"))
    st, certb = L.submit(("reserve", 3, L.root, "nu1", "digA", 8, (6,)))
    out.append((
        "the second addition retried on the new root",
        (st, L.att["nu1"]["O"] == frozenset({3, 4, 5, 6})),
        ("OK", True),
    ))
    before = (L.rev, L.root, dict(L.att["nu1"]))
    st = L.submit(("reserve", 4, L.root, "nu1", "digA", 8, (7,)))[0]
    out.append((
        "addition the rule refuses (1+7 is not < 8) leaves no trace",
        (st, before == (L.rev, L.root, dict(L.att["nu1"]))),
        ("SOURCE_REFUSED", True),
    ))
    out.append((
        "release against a certificate that does not list the recipient",
        L.release("nu1", 6, certa),
        False,
    ))
    out.append((
        "release against the covering certificate",
        L.release("nu1", 6, certb),
        True,
    ))
    out.append(("abort", L.submit(("abort", 4, L.root, "nu1"))[0], "OK"))
    st, _ = L.submit(("reserve", 5, L.root, "nu2", "digC", 8, (7,)))
    out.append((
        "after the abort, a new attempt requests a new recipient {7}",
        st,
        "SOURCE_REFUSED" if policy == "cum" else "OK",
    ))
    st, _ = L.submit(("reserve", L.rev + 1, L.root, "nu2", "digC", 8, (3, 4)))
    out.append(("after the abort, a new attempt over already charged {3,4}", st, "OK"))
    L2 = Ledger(8, 1, {1, 2}, policy)
    c = ("reserve", 1, L2.root, "nu1", "digA", 8, (3,))
    out.append((
        "crash after the reservation is durable, before the certificate returns",
        L2.submit(c, crash_after_persist=True)[0],
        "CRASH",
    ))
    out.append((
        "restart: recipient reserved, nothing released",
        (3 in L2.att["nu1"]["O"], len(L2.released_world)),
        (True, 0),
    ))
    st, cert = L2.submit(c)
    out.append(("restart: the identical request is idempotent", st, "IDEMPOTENT"))
    out.append(("restart: release now allowed", L2.release("nu1", 3, cert), True))
    L3 = Ledger(8, 1, {1, 2}, policy)
    c = ("reserve", 1, L3.root, "nu1", "digA", 8, (3,))
    out.append((
        "crash before the reservation is durable",
        L3.submit(c, crash_before_persist=True)[0],
        "CRASH",
    ))
    out.append((
        "restart: no reservation, release blocked",
        L3.release("nu1", 3, ("reserve", 1, L3.root, "nu1", "digA", (3,), "x")),
        False,
    ))
    L4 = Ledger(4, 1, set(), policy)
    serve = (11, 12, 13, 14, 15)
    out.append((
        "pre-check of an attempt with threshold 4 and five participants to serve",
        L4.precheck(4, (), len(serve)),
        "OK",
    ))
    out.append((
        "private token before the attempt is registered",
        L4.deliver("nu1", 11),
        False,
    ))
    st, cert = L4.submit(("reserve", 1, L4.root, "nu1", "digA", 4, (), serve))
    out.append(("registration without public recipients", st, "OK"))
    out.append((
        "private tokens to the five registered online participants",
        [L4.deliver("nu1", i) for i in serve],
        [True] * 5,
    ))
    out.append((
        "private token to a participant outside the registered set",
        L4.deliver("nu1", 16),
        False,
    ))
    out.append((
        "public record for an online participant that is not reserved",
        L4.release("nu1", 11, cert),
        False,
    ))
    for i in serve[:4]:
        L4.ack("nu1", i)
    out.append((
        "commit while one acknowledgment is missing",
        L4.submit(("commit", 2, L4.root, "nu1"))[0],
        "ACK_MISSING",
    ))
    before = sorted(L4.charged())
    st, _ = L4.submit(("defer", 2, L4.root, "nu1", 15))
    out.append((
        "the silent participant is deferred; no charge changes",
        (st, sorted(L4.charged()) == before),
        ("OK", True),
    ))
    out.append((
        "a second deferral of the same participant",
        L4.submit(("defer", 3, L4.root, "nu1", 15))[0],
        "NOT_SERVED",
    ))
    st, _ = L4.submit(("commit", 3, L4.root, "nu1"))
    a = L4.att["nu1"]
    out.append((
        "commit with private tokens only, after the deferral: four participants served at threshold 4",
        (st, len(a["serve"] | a["O"]), sorted(a["deferred"]), sorted(a["O"])),
        ("OK", 4, [15], []),
    ))
    L5 = Ledger(4, 1, set(), policy)
    L5.submit(("reserve", 1, L5.root, "nu1", "digA", 4, (), (11, 12, 13, 14)))
    for i in (11, 12, 13, 14):
        L5.deliver("nu1", i)
    for i in (11, 12, 13):
        L5.ack("nu1", i)
    L5.submit(("defer", 2, L5.root, "nu1", 14))
    out.append((
        "a deferral that leaves fewer than t_a participants blocks the commit",
        L5.submit(("commit", 3, L5.root, "nu1"))[0],
        "TOO_FEW_SERVED",
    ))
    L5.submit(("abort", 3, L5.root, "nu1"))
    out.append(("private token after the abort", L5.deliver("nu1", 11), False))
    M = Ledger(8, 1, {1, 2}, policy)
    out.append((
        "snapshot attempt reserves {3,4,5}",
        M.submit(("reserve", 1, M.root, "nu1", "digS", 8, (3, 4, 5), None, "snap"))[0],
        "OK",
    ))
    out.append((
        "the snapshot attempt aborts",
        M.submit(("abort", 2, M.root, "nu1"))[0],
        "OK",
    ))
    out.append((
        "difference retry with {6,7} after the aborted snapshot attempt",
        M.submit(("reserve", 3, M.root, "nu2", "digD", 8, (6, 7), None, "diff"))[0],
        "OK",
    ))
    out.append((
        "recipients charged to the source after the retry",
        sorted(M.O_source | M.charged()),
        [1, 2, 6, 7],
    ))
    out.append((
        "a reservation that changes the format of a registered attempt",
        M.submit(("reserve", 4, M.root, "nu2", "digD", 8, (), None, "snap"))[0],
        "NONCE_REUSE",
    ))
    R = Ledger(8, 1, set(), policy)
    online = tuple(range(11, 19))
    st, certR = R.submit(("reserve", 1, R.root, "nu1", "digR", 8, (9,), online))
    for i in online:
        R.deliver("nu1", i)
        R.ack("nu1", i)
    for j in (0, 1, 0):
        R.release("nu1", 9, certR, j)
    out.append((
        "commit with records of two distinct dealers for the public recipient (nD - fD = 3)",
        R.submit(("commit", 2, R.root, "nu1"))[0],
        "RECORDS_MISSING",
    ))
    out.append((
        "a third dealer publishes a record for the public recipient",
        R.release("nu1", 9, certR, 2),
        True,
    ))
    out.append((
        "commit with records of three distinct dealers",
        R.submit(("commit", 2, R.root, "nu1"))[0],
        "OK",
    ))
    L6 = Ledger(3, 2, set(), policy)
    out.append((
        "threshold 3 -> 2 with two exposed participants: pre-check refuses, no candidate exists",
        (L6.precheck(2, (), 5), L6.candidates, len(L6.released_world)),
        ("PRECHECK_REFUSED", 0, 0),
    ))
    L7 = Ledger(8, 1, set(), policy)
    out.append((
        "threshold 8 -> 3 with one public recipient: pre-check admits",
        (L7.precheck(3, (21,), 6), L7.candidates),
        ("OK", 1),
    ))
    out.append((
        "threshold 8 -> 2 with one public recipient: pre-check refuses",
        (L7.precheck(2, (21,), 6), L7.candidates),
        ("PRECHECK_REFUSED", 1),
    ))
    return all(g == w for _, g, w in out), out


def schedule(policy, fmt="diff"):
    obs = []
    L = Ledger(8, 1, {1, 2}, policy, fmt=fmt)
    online = tuple(range(11, 19))
    L.precheck(8, (3, 4), len(online))
    L.submit(("reserve", 1, L.root, "nu1", "digA", 8, (3, 4), online))
    add = ("reserve", 2, L.root, "nu1", "digA", 8, (5,))
    st = L.submit(add, crash_after_persist=True)[0]
    obs.append((
        "A  restart after the durable addition: revision, recipients, tokens released before it",
        (
            st,
            L.rev,
            sorted(L.att["nu1"]["O"]),
            len(L.released_world) + len(L.direct_world),
        ),
    ))
    st, cert = L.submit(add)
    obs.append(("A  repeated command", st))
    obs.append((
        "A  public record for recipient 5 against the returned certificate",
        L.release("nu1", 5, cert),
    ))
    for i in (3, 4):
        L.release("nu1", i, cert)
    for i in online:
        L.deliver("nu1", i)
    L.submit(("abort", 3, L.root, "nu1"))
    L.precheck(8, (6,), len(online))
    st6, cert6 = L.submit(("reserve", 4, L.root, "nu2", "digB", 8, (6,), online))
    obs.append(("B  retry with a new recipient {6}", st6))
    st7, cert7 = L.submit(("reserve", L.rev + 1, L.root, "nu2", "digB", 8, (7,)))
    obs.append(("B  second new recipient {7}", st7))
    st8, cert8 = L.submit(("reserve", L.rev + 1, L.root, "nu2", "digB", 8, (8,)))
    obs.append(("B  third new recipient {8}", st8))
    last = [c for c in (cert6, cert7, cert8) if c is not None][-1]
    for i in last[5]:
        for j in range(L.nD - L.fD):
            L.release("nu2", i, last, j)
    obs.append((
        "B  recipients charged to the source after the retry",
        sorted(L.O_source | L.charged()),
    ))
    for i in online:
        L.deliver("nu2", i)
    for i in online[:-1]:
        L.ack("nu2", i)
    obs.append((
        "C  commit with one missing acknowledgment",
        L.submit(("commit", L.rev + 1, L.root, "nu2"))[0],
    ))
    obs.append((
        "C  deferral of the silent participant",
        L.submit(("defer", L.rev + 1, L.root, "nu2", online[-1]))[0],
    ))
    st = L.submit(("commit", L.rev + 1, L.root, "nu2"))[0]
    a = L.att["nu2"]
    obs.append((
        "C  commit: status, participants served, deferred to re-issuance",
        (st, len(a["serve"] | a["O"]), sorted(a["deferred"])),
    ))
    obs.append((
        "C  final ledger: revision, statuses, recipients charged to the source",
        (
            L.rev,
            [L.att[n]["status"] for n in sorted(L.att)],
            sorted(L.O_source | L.charged()),
        ),
    ))
    obs.append((
        "C  the re-issued share of the deferred participant verifies",
        reissue_check(online[-1]),
    ))
    N = Ledger(8, 1, set(a["O"]), policy, fmt=fmt)
    ok = N.precheck(3, (21,), 6)
    st, certN = N.submit(("reserve", 1, N.root, "nu3", "digC", 3, (21,), (11, 12, 13)))
    for i in (11, 12, 13):
        N.deliver("nu3", i)
        N.ack("nu3", i)
    for j in range(N.nD - N.fD):
        N.release("nu3", 21, certN, j)
    obs.append((
        "D  reduction to threshold 3 with one public recipient: pre-check, reservation, commit",
        (ok, st, N.submit(("commit", 2, N.root, "nu3"))[0]),
    ))
    N2 = Ledger(8, 1, set(a["O"]), policy, fmt=fmt)
    obs.append((
        "D  reduction to threshold 2 with one public recipient: pre-check, candidates, tokens",
        (
            N2.precheck(2, (21,), 6),
            N2.candidates,
            len(N2.released_world) + len(N2.direct_world),
        ),
    ))
    E = Ledger(8, 1, set(a["O"]), policy, fmt=fmt)
    serve = (11, 12, 13, 14, 15, 16, 17, 18, 19)
    E.precheck(8, (), len(serve))
    st, certE = E.submit(("reserve", 1, E.root, "nu4", "digD", 8, (), serve))
    dl = sum(E.deliver("nu4", i) for i in serve)
    pub = E.release("nu4", 11, certE)
    for i in serve[:-1]:
        E.ack("nu4", i)
    E.submit(("defer", 2, E.root, "nu4", serve[-1]))
    stc = E.submit(("commit", 3, E.root, "nu4"))[0]
    e = E.att["nu4"]
    obs.append((
        "E  private tokens only: tokens delivered, unreserved public record, commit, served",
        (dl, pub, stc, len(e["serve"] | e["O"])),
    ))
    res = []
    for agnostic in (False, True):
        G = Ledger(8, 1, {1, 2}, policy, fmt=fmt, fmt_agnostic=agnostic)
        G.submit(("reserve", 1, G.root, "nu5", "digS", 8, (3, 4, 5), None, "snap"))
        G.submit(("abort", 2, G.root, "nu5"))
        res.append((
            G.submit(("reserve", 3, G.root, "nu6", "digD", 8, (6, 7), None, "diff"))[0],
            sorted(G.O_source | G.charged()),
        ))
    obs.append((
        "G  snapshot {3,4,5} aborted, difference retry {6,7}: status, charged; format-agnostic L_sigma",
        (res[0][0], res[0][1], res[1][0]),
    ))
    cases = [
        participant_case(fmt, True, True, "before"),
        participant_case(fmt, True, True, "after"),
        participant_case(fmt, True, False, "after"),
        participant_case(fmt, False, True, "between"),
    ]
    obs.append((
        "H  participant crash before / after the atomic install; faulty: no state check, two writes",
        cases,
    ))
    r, sid, n, ok = snapshot_return(fmt, "correct")
    obs.append((
        "I  return after two missed refreshes: reads, state, installs, (4); faulty: source rule, no epoch check",
        (
            (r, sid, n, ok),
            snapshot_return(fmt, "source")[1:3],
            snapshot_return(fmt, "noorder")[1:3],
        ),
    ))
    return obs


class Participant:
    def __init__(
        self, sid, epoch, v, rho, atomic=True, rule="correct", verify_install=True
    ):
        self.disk = dict(
            sid=sid,
            epoch=epoch,
            v=v,
            rho=rho,
            n=0,
            staged={},
            commitments={},
            aborted=set(),
            installed=set(),
            bindings={},
        )
        self.atomic, self.rule = atomic, rule
        self.verify_install = verify_install

    def trust_state(self, tgt, epoch, alpha, commitment):
        from field import P

        entry = (epoch, alpha % P, commitment % P)
        if not 0 < alpha < P or epoch < 0:
            raise ValueError("invalid public state")
        old = self.disk["commitments"].get(tgt)
        if old is not None and old != entry:
            raise ValueError("state commitment is immutable")
        self.disk["commitments"][tgt] = entry

    def stage(self, nu, src, tgt, epoch, fmt, dv, drho):
        from field import P

        binding = (src, tgt, epoch, fmt)
        if (
            nu in self.disk["aborted"]
            or self.disk["bindings"].get(nu, binding) != binding
        ):
            return False
        known = self.disk["commitments"].get(tgt)
        if (
            known is None
            or known[0] != epoch
            or fmt not in ("diff", "snap")
            or not 0 <= dv < P
            or not 0 <= drho < P
        ):
            return False
        if fmt == "snap" and (dv + known[1] * drho) % P != known[2]:
            return False
        if fmt == "diff" and self.disk["sid"] == src:
            if (
                self.disk["v"] + dv + known[1] * (self.disk["rho"] + drho)
            ) % P != known[2]:
                return False
        self.disk["staged"][nu] = (src, tgt, epoch, fmt, dv, drho)
        self.disk["bindings"][nu] = binding
        return True

    def on_abort(self, nu):
        if nu in self.disk["installed"]:
            return "ALREADY_COMMITTED"
        self.disk["aborted"].add(nu)
        self.disk["staged"].pop(nu, None)
        return "ABORTED"

    def applicable(self, src, epoch, fmt):
        d = self.disk
        if self.rule == "noguard":
            return True
        if self.rule == "source":
            return d["sid"] == src
        if self.rule == "noorder":
            return fmt == "snap" or d["sid"] == src
        return epoch > d["epoch"] and (fmt == "snap" or d["sid"] == src)

    def on_commit(self, nu, crash=None):
        from field import P

        d = self.disk
        if nu in d["aborted"]:
            return "ABORTED"
        if nu not in d["staged"]:
            return "NOTHING_STAGED"
        src, tgt, epoch, fmt, dv, drho = d["staged"][nu]
        applied = self.applicable(src, epoch, fmt)
        if applied:
            v, rho = (
                ((d["v"] + dv) % P, (d["rho"] + drho) % P)
                if fmt == "diff"
                else (dv, drho)
            )
            known = d["commitments"].get(tgt)
            if self.verify_install and (
                known is None
                or known[0] != epoch
                or (v + known[1] * rho) % P != known[2]
            ):
                return "INVALID_TOKEN"
            if crash == "before":
                return "CRASH"
            if self.atomic:
                d.update(sid=tgt, epoch=epoch, v=v, rho=rho, n=d["n"] + 1)
                d["installed"].add(nu)
            else:
                d.update(v=v, rho=rho, n=d["n"] + 1)
                if crash == "between":
                    return "CRASH"
                d.update(sid=tgt, epoch=epoch)
            if crash == "after":
                return "CRASH"
        for k in [
            k
            for k, x in d["staged"].items()
            if (k == nu and applied) or x[2] <= d["epoch"]
        ]:
            del d["staged"][k]
        return "OK" if applied else "KEPT"


def participant_case(fmt, atomic, guard, crash, i=11, kD=2, t=8, seed=11):
    from field import P, bev

    rng = random.Random(seed)
    alpha = rng.randrange(1, P)
    As, Ms, Aa, Ma = (
        [[rng.randrange(P) for _ in range(t)] for _ in range(kD)] for _ in range(4)
    )
    vs, rs, va, ra = bev(As, 0, i), bev(Ms, 0, i), bev(Aa, 0, i), bev(Ma, 0, i)
    part = Participant(
        "nu0",
        0,
        vs,
        rs,
        atomic=atomic,
        rule="correct" if guard else "noguard",
        verify_install=atomic and guard,
    )
    part.trust_state("nu2", 1, alpha, (va + alpha * ra) % P)
    token = ((va - vs) % P, (ra - rs) % P) if fmt == "diff" else (va, ra)
    part.stage("nu2", "nu0", "nu2", 1, fmt, *token)
    part.on_commit("nu2", crash=crash)
    part.on_commit("nu2")
    d = part.disk
    return ((d["v"] + alpha * d["rho"]) % P == (va + alpha * ra) % P, d["n"])


def snapshot_return(fmt, rule, nD=7, kD=3, t=8, i=11, seed=13):
    from field import P, bev, lagrange_at_zero

    rng = random.Random(seed)
    alpha = rng.randrange(1, P)
    st = [
        tuple(
            [[rng.randrange(P) for _ in range(t)] for _ in range(kD)] for _ in range(2)
        )
        for _ in range(3)
    ]
    z = list(range(1, nD + 1))

    def record(k, j):
        (Ak, Mk), (Ap, Mp) = st[k], st[k - 1]
        if fmt == "diff":
            return (
                (bev(Ak, z[j], i) - bev(Ap, z[j], i)) % P,
                (bev(Mk, z[j], i) - bev(Mp, z[j], i)) % P,
            )
        return (bev(Ak, z[j], i), bev(Mk, z[j], i))

    def token(k):
        lam, parts = lagrange_at_zero(z[:kD]), [record(k, j) for j in range(kD)]
        return (
            sum(l * x[0] for l, x in zip(lam, parts)) % P,
            sum(l * x[1] for l, x in zip(lam, parts)) % P,
        )

    A0, M0 = st[0]
    part = Participant("nu0", 0, bev(A0, 0, i), bev(M0, 0, i), rule=rule)
    for k in (1, 2):
        Ak, Mk = st[k]
        part.trust_state(
            f"nu{k}", k, alpha, (bev(Ak, 0, i) + alpha * bev(Mk, 0, i)) % P
        )
    start, reads = (2 if fmt == "snap" else 1), 0
    for k in range(start, 3):
        reads += kD
        part.stage(f"nu{k}", f"nu{k - 1}", f"nu{k}", k, fmt, *token(k))
        part.on_commit(f"nu{k}", crash="after" if k == 2 else None)
    for k in (2, 1):
        part.stage(f"nu{k}", f"nu{k - 1}", f"nu{k}", k, fmt, *token(k))
        part.on_commit(f"nu{k}")
    d = part.disk
    A, M = st[d["epoch"]]
    ok = (d["v"] + alpha * d["rho"]) % P == (bev(A, 0, i) + alpha * bev(M, 0, i)) % P
    return reads, d["sid"], d["n"], ok


def reissue_check(i, kD=2, nD=4, t=8, seed=7):
    from field import P, bev, lagrange_at_zero

    rng = random.Random(seed)
    alpha = rng.randrange(1, P)
    A = [[rng.randrange(P) for _ in range(t)] for _ in range(kD)]
    M = [[rng.randrange(P) for _ in range(t)] for _ in range(kD)]
    C = [[(A[k][l] + alpha * M[k][l]) % P for l in range(t)] for k in range(kD)]
    z = list(range(1, nD + 1))
    T = [1, 3]
    lam = lagrange_at_zero([z[j] for j in T])
    v = sum(l * bev(A, z[j], i) for l, j in zip(lam, T)) % P
    rho = sum(l * bev(M, z[j], i) for l, j in zip(lam, T)) % P
    return (v + alpha * rho) % P == bev(C, 0, i)


def fuzz(policy, runs, steps, persist_first=True):
    violated = ops = 0
    for seed in range(runs):
        rng = random.Random(seed)
        L = Ledger(
            rng.randint(5, 12),
            rng.randint(0, 2),
            set(rng.sample(range(1, 30), rng.randint(0, 2))),
            policy,
            persist_first,
            reservation_only=True,
        )
        certs, n_att = [], 0
        try:
            for _ in range(steps):
                ops += 1
                r = rng.random()
                act = L.active()
                if any(a["status"] == "COMMITTED" for a in L.att.values()):
                    break
                if r < 0.30:
                    if act:
                        nu = act[0]
                        digest, ta = L.att[nu]["digest"], L.att[nu]["t"]
                    else:
                        n_att += 1
                        nu, digest, ta = f"nu{n_att}", f"d{n_att}", rng.randint(2, 12)
                    cmd = (
                        "reserve",
                        L.rev + 1,
                        L.root,
                        nu,
                        digest,
                        ta,
                        tuple(rng.sample(range(1, 30), rng.randint(1, 3))),
                    )
                    st, cert = L.submit(
                        cmd,
                        crash_before_persist=rng.random() < 0.05,
                        crash_after_persist=rng.random() < 0.08,
                    )
                    if cert:
                        certs.append(cert)
                    if st == "CRASH_AFTER_CERT":
                        L.released_world.add((nu, cmd[6][0]))
                elif r < 0.45 and L.applied:
                    cmd = rng.choice(list(L.applied.values()))[0]
                    assert L.submit(cmd)[0] == "IDEMPOTENT"
                    L.submit(("reserve", L.rev + 1, H("old"), "nuX", "dX", 9, (1,)))
                elif r < 0.70 and certs:
                    cert = rng.choice(certs)
                    if cert[0] == "reserve" and cert[5]:
                        L.release(cert[3], rng.choice(cert[5]), cert)
                elif r < 0.82 and act:
                    L.submit(("abort", L.rev + 1, L.root, act[0]))
                elif r < 0.86 and act:
                    L.submit(("commit", L.rev + 1, L.root, act[0]))
                elif r < 0.93:
                    L.crash()
                L.invariants()
        except AssertionError:
            violated += 1
    return violated, ops


def quorum_uniqueness(nD, fD):
    h = q = nD - fD
    return not any(fD + a >= q and fD + (h - a) >= q for a in range(h + 1))
