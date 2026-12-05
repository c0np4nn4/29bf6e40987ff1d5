from dataclasses import dataclass, asdict
import hashlib
import json
from field import P


def encode(x):
    return json.dumps(x, sort_keys=True, separators=(",", ":")).encode()


def digest(x):
    return hashlib.sha256(encode(x)).hexdigest()


class Merkle:
    def __init__(self, values):
        if not values:
            raise ValueError("empty tree")
        self.values = list(values)
        self.levels = [
            [
                hashlib.sha256(b"L" + encode((i, v))).digest()
                for i, v in enumerate(values)
            ]
        ]
        while len(self.levels[-1]) > 1:
            level = self.levels[-1]
            self.levels.append([
                hashlib.sha256(
                    b"N" + level[i] + level[min(i + 1, len(level) - 1)]
                ).digest()
                for i in range(0, len(level), 2)
            ])
        self.root = self.levels[-1][0].hex()

    def proof(self, index):
        if not 0 <= index < len(self.values):
            raise IndexError(index)
        proof = []
        for level in self.levels[:-1]:
            proof.append(level[min(index ^ 1, len(level) - 1)].hex())
            index //= 2
        return proof

    @staticmethod
    def verify(root, count, index, value, proof):
        if not 0 <= index < count or len(proof) != (count - 1).bit_length():
            return False
        h = hashlib.sha256(b"L" + encode((index, value))).digest()
        try:
            for p in proof:
                other = bytes.fromhex(p)
                if len(other) != 32:
                    return False
                h = hashlib.sha256(
                    b"N" + (other + h if index % 2 else h + other)
                ).digest()
                index //= 2
            return h.hex() == root
        except (ValueError, TypeError):
            return False


@dataclass(frozen=True)
class Record:
    source: str
    nonce: str
    fmt: str
    dealer: int
    recipient: int
    row_digest: str
    E: int
    key_generation: int
    ciphertext: str
    pop: bool
    signature: str

    def wire(self):
        return asdict(self)


class Archive:
    def __init__(self, nD):
        self.nD = nD
        self.generations = [0] * nD
        self.signed, self.plaintexts, self.records, self.bindings, self.frozen = (
            {},
            {},
            {},
            {},
            {},
        )

    def bind(self, source, nonce, fmt, row_digests):
        value = (source, fmt, tuple(row_digests))
        if nonce in self.bindings and self.bindings[nonce] != value:
            raise ValueError("attempt rebound")
        if len(row_digests) != self.nD or fmt not in ("diff", "snap"):
            raise ValueError("invalid binding")
        self.bindings[nonce] = value

    def rotate(self, dealer):
        self.generations[dealer] += 1

    def issue(
        self, source, nonce, fmt, dealer, recipient, row_digest, v, rho, E, pop=True
    ):
        generation = self.generations[dealer]
        cipher = digest((
            "IDEAL-CIPHERTEXT",
            len(self.plaintexts),
            source,
            nonce,
            dealer,
            recipient,
            generation,
        ))
        unsigned = (
            source,
            nonce,
            fmt,
            dealer,
            recipient,
            row_digest,
            E,
            generation,
            cipher,
            pop,
        )
        signature = digest(("IDEAL-SIGNATURE", unsigned))
        record = Record(*unsigned, signature)
        self.signed[signature] = record
        self.plaintexts[cipher] = (v, rho)
        return record

    def authentic(self, record):
        return self.signed.get(record.signature) == record

    def admit(self, ledger, cert, record):
        r = record
        if (
            not 0 <= r.dealer < self.nD
            or not self.authentic(r)
            or r.nonce not in self.bindings
        ):
            return False
        source, fmt, rows = self.bindings[r.nonce]
        if (source, fmt, rows[r.dealer]) != (r.source, r.fmt, r.row_digest):
            return False
        key = (r.source, r.nonce, r.dealer, r.recipient)
        if key in self.records:
            return self.records[key] == r
        if r.nonce in self.frozen or self.generations[r.dealer] != r.key_generation:
            return False
        if not ledger.release(r.nonce, r.recipient, cert, r.dealer):
            return False
        self.records[key] = r
        return True

    def freeze(self, ledger, nonce):
        if ledger.att[nonce]["status"] != "COMMITTED":
            raise ValueError("not committed")
        if nonce not in self.frozen:
            records = [r for key, r in sorted(self.records.items()) if r.nonce == nonce]
            self.frozen[nonce] = (
                records,
                Merkle([r.wire() for r in records]) if records else None,
            )
        return self.frozen[nonce][1]

    def opening(self, record):
        records, tree = self.frozen[record.nonce]
        index = records.index(record)
        return index, tree.proof(index)

    def anchored(self, record, opening):
        if record.nonce not in self.frozen or not self.authentic(record):
            return False
        records, tree = self.frozen[record.nonce]
        if tree is None:
            return False
        index, proof = opening
        return Merkle.verify(tree.root, len(records), index, record.wire(), proof)

    def decrypt(self, record):
        if not self.authentic(record):
            raise ValueError("unauthenticated record")
        return self.plaintexts[record.ciphertext]


def plaintext_dispute(
    archive, record, opening, alpha, claimed_pair, valid_decryption_proof
):
    if not archive.anchored(record, opening):
        return "INADMISSIBLE"
    if not record.pop:
        return "DEALER_LOSES"
    if not valid_decryption_proof or claimed_pair != archive.decrypt(record):
        return "CLAIMANT_LOSES"
    return (
        "CLAIMANT_LOSES"
        if (claimed_pair[0] + alpha * claimed_pair[1]) % P == record.E
        else "DEALER_LOSES"
    )


def trace(row, i):
    values, power = [0], 1
    for coefficient in row:
        values.append((values[-1] + coefficient * power) % P)
        power = power * i % P
    return values


def evaluation_dispute(row, i, E, dealer_trace, claimant_trace, anchored_row_digest):
    T = len(row)
    if not T or digest(row) != anchored_row_digest:
        return dict(status="INADMISSIBLE", losers=[], rounds=0, openings=0)
    losers = []
    for who, values in [("dealer", dealer_trace), ("claimant", claimant_trace)]:
        if (
            len(values) != T + 1
            or any(type(v) is not int or not 0 <= v < P for v in values)
            or values[0] != 0
            or (values[-1] != E if who == "dealer" else values[-1] == E)
        ):
            losers.append(who)
    if losers:
        return dict(status="ENDPOINT", losers=losers, rounds=0, openings=0)
    trees = [Merkle(dealer_trace), Merkle(claimant_trace)]
    openings = 0

    def read(tree, index):
        nonlocal openings
        value = tree.values[index]
        assert Merkle.verify(tree.root, T + 1, index, value, tree.proof(index))
        openings += 1
        return value

    for tree in trees:
        read(tree, 0)
        read(tree, T)
    lo, hi, rounds = 0, T, 0
    while hi - lo > 1:
        mid = (lo + hi) // 2
        if read(trees[0], mid) == read(trees[1], mid):
            lo = mid
        else:
            hi = mid
        rounds += 1
    assert (
        dealer_trace[lo] == claimant_trace[lo]
        and dealer_trace[hi] != claimant_trace[hi]
    )
    row_tree = Merkle(row)
    assert Merkle.verify(row_tree.root, T, lo, row[lo], row_tree.proof(lo))
    openings += 1
    expected = (dealer_trace[lo] + row[lo] * pow(i, lo, P)) % P
    losers = [
        who
        for who, values in [("dealer", dealer_trace), ("claimant", claimant_trace)]
        if values[hi] != expected
    ]
    assert losers
    return dict(
        status="STEP",
        losers=losers,
        rounds=rounds,
        openings=openings,
        disputed_coefficient=lo,
    )


def availability_dispute(
    archive,
    nonce,
    recipient,
    dealer,
    reserved,
    deadline,
    response=None,
    response_time=None,
    now=None,
):
    if nonce not in archive.frozen or recipient not in reserved:
        return "INADMISSIBLE"
    if response is not None and response_time is not None and response_time <= deadline:
        record, opening = response
        if (record.nonce, record.recipient, record.dealer) == (
            nonce,
            recipient,
            dealer,
        ) and archive.anchored(record, opening):
            return "RESOLVED_SERVICE_FEE"
    return (
        "NONRESPONSE_AFTER_DEADLINE"
        if now is not None and now > deadline
        else "PENDING"
    )
