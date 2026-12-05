import argparse
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
import json
from pathlib import Path
import resource
import shutil
import hashlib
import platform
import os
import time
import traceback
from web3 import Web3
from common import (
    ROOT,
    BINARY,
    ZERO,
    Native,
    Chain,
    raw,
    point,
    signature,
    header,
    decryption,
    opening,
    save,
)
from processes import Authority, Process


class Experiment:
    def __init__(self, out, n=4, k=2, f=1, delta=1, cumulative=True, workers=8):
        self.out = Path(out).resolve()
        if (self.out / "roles").exists():
            raise FileExistsError(f"Use a fresh result directory: {self.out}")
        self.out.mkdir(parents=True, exist_ok=True)
        self.n = n
        self.k = k
        self.f = f
        self.delta = delta
        self.workers = workers
        self.events = []
        self.processes = []
        self.participants = {}
        self.states = {}
        self.keys = {}
        self.records = {}
        self.reconstructions = []
        self.public_known = {}
        resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
        self.chain = Chain(self.out)
        self.native = Native()
        self.ca = Authority(self.out / "tls")
        self.pool = ThreadPoolExecutor(workers)
        shutil.copy2(BINARY, self.out / "vess-prototype")
        self.ca.binary = self.out / "vess-prototype"
        files = [
            *(ROOT / "rust/src").glob("*.rs"),
            *(ROOT / "contracts/src").glob("*.sol"),
            *(ROOT / "runner").glob("*.py"),
            ROOT / "rust/Cargo.lock",
            ROOT / "rust/Cargo.toml",
        ]
        save(
            self.out / "provenance.json",
            dict(
                binary_sha256=hashlib.sha256(self.ca.binary.read_bytes()).hexdigest(),
                sources={
                    str(p.relative_to(ROOT)): hashlib.sha256(p.read_bytes()).hexdigest()
                    for p in files
                },
                platform=platform.platform(),
                python=platform.python_version(),
                transport="TLS 1.3; per-role certificates; direct role mTLS for private shares, archives and reconstruction; public generation coordinated by controller; TCP/IP headers excluded",
                chain="local Anvil Cancun; block gas limit disabled; code size limit enforced; complaint time explicitly advanced",
            ),
        )
        self.ledger = self.chain.deploy("VessLedger", (n, k, f, delta, cumulative))
        self.board = self.chain.deploy("GenerationBoard", (self.ledger.address,))
        self.tx(
            self.ledger.functions.setBoard(self.board.address), "set-generation-board"
        )
        self.owner = self.spawn("owner", 1)
        ownerkey = self.owner.call("keys")["signer"]
        self.params = dict(
            n=n,
            k=k,
            f=f,
            ledger=dict(
                address=f"127.0.0.1:{self.chain.port}", contract=self.ledger.address
            ),
            board=dict(
                address=f"127.0.0.1:{self.chain.port}", contract=self.board.address
            ),
            owner=ownerkey,
        )
        self.owner.call("configure", params=self.params)
        self.dealers = [self.spawn("dealer", i) for i in range(1, n + 1)]
        for dealer in self.dealers:
            dealer.call("configure", params=self.params)
            keys = dealer.call("keys")
            self.tx(
                self.ledger.functions.registerDealer(
                    dealer.id, point(keys["signer"]), self.chain.accounts[dealer.id]
                ),
                "register-dealer",
                value=10**17,
            )
        self.archives = [self.spawn("archive", i) for i in range(1, 3)]
        for dealer in self.dealers:
            self.peers(dealer, self.dealers)

    def spawn(self, role, id):
        actor = Process(self.ca, self.out / "roles" / f"{role}-{id}", role, id)
        self.processes.append(actor)
        return actor

    def peers(self, p, others):
        changed = [
            x.descriptor()
            for x in others
            if p.peer_descriptors.get((x.role, x.id)) != x.descriptor()
        ]
        if changed:
            p.call("set_peers", peers=changed)

    def connect_participant(self, p):
        self.peers(p, [*self.dealers, *self.archives, self.owner])
        for other in [*self.dealers, *self.archives, self.owner]:
            self.peers(other, [p])

    def tx(self, fn, label, **args):
        return self.chain.send(fn, label, **args)

    def parallel(self, fn, items):
        return list(self.pool.map(fn, items))

    def resource_sample(self):
        result = {}
        ticks = os.sysconf("SC_CLK_TCK")
        for pid in [
            os.getpid(),
            self.chain.proc.pid,
            self.native.proc.pid,
            *[p.proc.pid for p in self.processes],
        ]:
            try:
                stat = Path(f"/proc/{pid}/stat").read_text().split()
                status = Path(f"/proc/{pid}/status").read_text()
                rss = next(
                    int(x.split()[1])
                    for x in status.splitlines()
                    if x.startswith("VmRSS:")
                )
                result[pid] = dict(
                    cpu=(int(stat[13]) + int(stat[14])) / ticks, rss_kib=rss
                )
            except (FileNotFoundError, ProcessLookupError, StopIteration):
                pass
        return result

    @contextmanager
    def phase(self, name, **attrs):
        before = self.resource_sample()
        positions = {id(p): len(p.calls) for p in self.processes}
        start = time.perf_counter_ns()
        first = len(self.chain.receipts)
        try:
            yield
        finally:
            elapsed = time.perf_counter_ns() - start
            after = self.resource_sample()
            calls = [
                c for p in self.processes for c in p.calls[positions.get(id(p), 0) :]
            ]
            event = dict(
                phase=name,
                wall_ns=elapsed,
                cpu_seconds=sum(
                    v["cpu"] - before.get(pid, {"cpu": 0})["cpu"]
                    for pid, v in after.items()
                ),
                aggregate_rss_kib_at_end=sum(v["rss_kib"] for v in after.values()),
                application_request_bytes=sum(c["request_bytes"] for c in calls),
                application_response_bytes=sum(c["response_bytes"] for c in calls),
                role_requests=len(calls),
                transactions=len(self.chain.receipts) - first,
                gas=sum(x["receipt"]["gasUsed"] for x in self.chain.receipts[first:]),
                blob_gas=sum(
                    x["receipt"].get("blobGasUsed", 0)
                    for x in self.chain.receipts[first:]
                ),
                **attrs,
            )
            event["peer_traffic"] = {
                key: sum(c.get("peer_traffic", {}).get(key, 0) for c in calls)
                for key in [
                    "tls_tx_bytes",
                    "tls_rx_bytes",
                    "application_request_bytes",
                    "application_response_bytes",
                    "requests",
                ]
            }
            self.events.append(event)
            save(self.out / "phases.json", self.events)
            print(json.dumps(event), flush=True)

    def nonce(self, label):
        return Web3.keccak(text=f"VESS-real:{label}").hex().removeprefix("0x")

    @staticmethod
    def recipient_component(packet, recipient):
        return dict(
            packet,
            ciphertext=dict(
                packet["ciphertext"],
                components=[
                    x
                    for x in packet["ciphertext"]["components"]
                    if x["recipient"] == recipient
                ],
            ),
        )

    def generation(
        self, label, source, t, epoch, fmt, offline=(), served=(), fault=None, hook=None
    ):
        nonce = self.nonce(label)
        source = source or ZERO.hex()
        deadline = 100000
        with self.phase("generation", nonce=nonce, t=t, epoch=epoch, format=fmt):
            for dealer in self.dealers:
                self.peers(dealer, self.dealers)
            self.tx(
                self.board.functions.startRun(
                    raw(nonce),
                    raw(source),
                    t,
                    deadline,
                    len(offline),
                    len(served) if source != ZERO.hex() else t,
                ),
                "generation-start",
            )
            keys = []
            for d in self.dealers:
                entry = d.call("start_run", nonce=nonce, source=source, t=t)
                keys.append(dict(id=d.id, pk=entry["pk"]))
                self.tx(
                    self.board.functions.postRunKey(
                        raw(nonce),
                        d.id,
                        point(entry["pk"]),
                        signature(entry["signature"]),
                    ),
                    "run-key",
                )
            self.tx(self.board.functions.closeRunKeys(raw(nonce)), "close-run-key-list")
            owner = None
            if source == ZERO.hex():
                owner = self.owner.call("owner_setup", nonce=nonce, keys=keys)
                self.parallel(
                    lambda d: d.call(
                        "receive_owner",
                        nonce=nonce,
                        package=self.recipient_component(owner, d.id),
                    ),
                    self.dealers,
                )

            def contribute(d):
                return d.call(
                    "make_contribution",
                    nonce=nonce,
                    fault=(fault or {}).get(d.id, ""),
                    victim=1,
                    publication_only=not (fault or hook),
                )

            packets = self.parallel(contribute, self.dealers)
            contributions = [p["contribution"] for p in packets]
            for d, p in zip(self.dealers, packets):
                c = p["contribution"]
                a = p["source_proof"]
                self.tx(
                    self.board.functions.postContribution(
                        raw(nonce),
                        d.id,
                        [point(p) for row in c["coefficients"] for p in row],
                        raw(c["record_root"]),
                        signature(c["signature"]),
                        point(a["point"]),
                        opening(a["opening"]),
                    ),
                    "contribution",
                )
            complaints = []
            for packet, c in zip(packets, contributions):
                missing = (fault or {}).get(c["dealer"], "") in (
                    "missing",
                    "unanswered_missing",
                )
                results = self.parallel(
                    lambda d: (
                        dict(valid=True, missing=True)
                        if missing and d.id == 1
                        else d.call(
                            "pull_contribution", nonce=nonce, dealer=c["dealer"]
                        )
                    ),
                    self.dealers,
                )
                if missing:
                    complaint = self.dealers[0].call(
                        "complain_missing", nonce=nonce, dealer=c["dealer"]
                    )
                    self.tx(
                        self.board.functions.complainMissing(
                            raw(nonce),
                            c["dealer"],
                            1,
                            signature(complaint["signature"]),
                        ),
                        "missing-complaint",
                    )
                    if (fault or {}).get(c["dealer"]) == "missing":
                        leaves = [ZERO.hex()] * self.n
                        for component in c["ciphertext"]["components"]:
                            leaves[component["recipient"] - 1] = (
                                self.board.functions
                                .genRecordDigest(
                                    raw(nonce),
                                    c["dealer"],
                                    component["recipient"],
                                    header(c["ciphertext"]["header"]),
                                    [int(x, 16) for x in component["c"]],
                                )
                                .call()
                                .hex()
                            )
                        tree = self.native.call("merkle", values=leaves)
                        component = c["ciphertext"]["components"][0]
                        self.tx(
                            self.board.functions.answerMissing(
                                raw(nonce),
                                c["dealer"],
                                1,
                                header(c["ciphertext"]["header"]),
                                [int(x, 16) for x in component["c"]],
                                opening(tree["openings"][0]),
                            ),
                            "signed-ciphertext-answer",
                        )
                        results[0] = self.dealers[0].call(
                            "receive_contribution",
                            nonce=nonce,
                            contribution=self.recipient_component(c, 1),
                            record_proof=tree["openings"][0],
                        )
                for d, result in zip(self.dealers, results):
                    if not result["valid"]:
                        component = next(
                            x
                            for x in c["ciphertext"]["components"]
                            if x["recipient"] == d.id
                        )
                        if result.get("bad_pop") or result.get("bad_encoding"):
                            self.tx(
                                self.board.functions.complainPublic(
                                    raw(nonce),
                                    c["dealer"],
                                    d.id,
                                    header(c["ciphertext"]["header"]),
                                    [int(x, 16) for x in component["c"]],
                                    opening(result["record_proof"]),
                                ),
                                "generation-public-invalid",
                            )
                            complaints.append(
                                dict(dealer=c["dealer"], recipient=d.id, witness=result)
                            )
                            continue
                        self.tx(
                            self.board.functions.complainInvalid(
                                raw(nonce),
                                c["dealer"],
                                d.id,
                                header(c["ciphertext"]["header"]),
                                [int(x, 16) for x in component["c"]],
                                opening(result["record_proof"]),
                                decryption(result["decryption"]),
                                result["coefficient"],
                                [point(p) for p in result["commitments"]],
                                [opening(p) for p in result["proofs"]],
                            ),
                            "generation-invalid-complaint",
                        )
                        complaints.append(
                            dict(dealer=c["dealer"], recipient=d.id, witness=result)
                        )
            if hook:
                hook(nonce, contributions)
            self.chain.advance(deadline + 1)
            self.tx(self.board.functions.finishRun(raw(nonce)), "finish-qualification")
            outputs = self.parallel(
                lambda d: d.call(
                    "finish_run",
                    nonce=nonce,
                    epoch=epoch,
                    format=fmt,
                    contributions=[
                        dict(c, ciphertext=dict(c["ciphertext"], components=[]))
                        for c in contributions
                    ],
                    owner_coefficients=owner["coefficients"] if owner else None,
                ),
                self.dealers,
            )
            st = outputs[0]["state"]
            assert all(p["state"] == st for p in outputs)
            self.tx(
                self.ledger.functions.registerCandidate(
                    raw(nonce),
                    raw(source),
                    t,
                    epoch,
                    fmt,
                    [point(p) for p in st["c0"]],
                    [raw(p) for p in st["row_roots"]],
                    [raw(p) for p in st["token_hashes"]],
                    [d.id for d in self.dealers],
                    [signature(p["signature"]) for p in outputs],
                ),
                "certify-state",
            )
            self.states[nonce] = st
            self.owner.call("register_state", state=st)
            for archive in self.archives:
                archive.call("put_state", state=st)
            self.parallel(
                lambda p: self.public_state(p, nonce, False),
                [p for p in self.participants.values() if p.id not in offline],
            )
            save(
                self.out / f"generation-{epoch}-{label}.json",
                dict(
                    state=st,
                    contributions=contributions,
                    complaints=complaints,
                    qualified=outputs[0]["qualified"],
                    complaint_window_seconds=deadline,
                    clock="Anvil evm_increaseTime; excluded from wall latency",
                ),
            )
            if source == ZERO.hex():
                self.parallel(lambda d: d.call("commit", nonce=nonce), self.dealers)
        return nonce

    def public_state(self, p, nonce, via_archive=True):
        known = self.public_known.setdefault(p.id, set())
        if nonce in known:
            return
        st = self.states[nonce]
        if st["format"] == 0 and st["source"] != ZERO.hex():
            self.public_state(p, st["source"], True)
        if via_archive:
            errors = []
            for archive in self.archives:
                if archive.proc.poll() is not None:
                    continue
                try:
                    self.peers(p, [archive])
                    self.peers(archive, [p])
                    p.call(
                        "fetch_state",
                        peer=f"archive-{archive.id}",
                        nonce=nonce,
                        blobs=st["epoch"] > 0,
                    )
                    known.add(nonce)
                    return
                except (OSError, EOFError, RuntimeError) as e:
                    errors.append(str(e))
                    continue
            raise RuntimeError(
                f"all authenticated state archives unavailable: {errors}"
            )
        p.call("register_state", state=st)
        known.add(nonce)

    def enroll(self, ids, nonce, reissue=False):
        with self.phase(
            "reissue" if reissue else "enrollment", nonce=nonce, count=len(ids)
        ):

            def prepare(id):
                if id not in self.participants:
                    p = self.spawn("participant", id)
                    p.call("configure", params=self.params)
                    self.connect_participant(p)
                    self.public_state(p, nonce)
                    self.participants[id] = p

            self.parallel(prepare, ids)
            for id in ids:
                p = self.participants[id]
                keys = p.call("renew_identity") if reissue else p.call("keys")
                self.keys[id] = keys
                deadline = self.chain.w3.eth.get_block("latest")["timestamp"] + 100000
                self.tx(
                    self.ledger.functions.beginIssue(
                        id,
                        raw(nonce),
                        point(keys["enc"]),
                        point(keys["signer"]),
                        deadline,
                        reissue,
                    ),
                    "begin-issue",
                )

            def issue(id):
                p = self.participants[id]
                result = None
                for d in self.dealers:
                    result = p.call(
                        "pull_subshare", nonce=nonce, dealer=d.id, mode="issue"
                    )
                    if result.get("ready"):
                        break
                assert result["ready"]
                return id, result

            results = self.parallel(issue, ids)
            for id, result in results:
                self.tx(
                    self.ledger.functions.finishIssue(
                        id, signature(result["signature"])
                    ),
                    "finish-issue",
                )

    def reserve(self, nonce, served, offline):
        with self.phase("reservation", nonce=nonce, public_recipients=len(offline)):
            st = self.states[nonce]
            source = st["source"]
            log = self.ledger.functions.logs(raw(source)).call()
            revision = log[0] + 1
            self.tx(
                self.ledger.functions.reserve(
                    raw(source), revision, log[1], raw(nonce), served, offline
                ),
                "reserve",
            )
            new = self.ledger.functions.logs(raw(source)).call()
            signatures = self.parallel(
                lambda d: d.call("sign_certificate", source=source, revision=revision),
                self.dealers,
            )
            value = dict(
                source=source,
                revision=revision,
                old_root=bytes(log[1]).hex(),
                nonce=nonce,
                state_digest=st["digest"],
                format=st["format"],
                recipients=offline,
                new_root=bytes(new[1]).hex(),
            )
            verified = self.dealers[0].call(
                "verify_certificate", tuple=value, signatures=signatures
            )
            assert verified["valid"]
            self.last_certificate = dict(tuple=value, signatures=signatures)
            save(
                self.out / f"certificate-{nonce}-{revision}.json", self.last_certificate
            )

    def deliver(self, nonce, ids):
        def deliver(id):
            p = self.participants[id]
            self.peers(p, self.dealers)
            result = None
            for d in self.dealers:
                result = p.call(
                    "pull_subshare", nonce=nonce, dealer=d.id, mode="private"
                )
                if result.get("ready"):
                    break
            assert result["ready"]
            return id, result

        with self.phase("private-delivery", nonce=nonce, count=len(ids)):
            results = self.parallel(deliver, ids)
            for at in range(0, len(results), 32):
                chunk = results[at : at + 32]
                self.tx(
                    self.ledger.functions.ack(
                        raw(nonce),
                        [i for i, r in chunk],
                        [signature(r["signature"]) for i, r in chunk],
                    ),
                    "acknowledge",
                )
        return results

    def metadata(self, p):
        r = p["record"]
        return (
            raw(r["nonce"]),
            r["dealer"],
            r["recipient"],
            point(r["component"]["pk"]),
            point(r["evaluation"]),
            raw(p["header_hash"]),
            raw(p["cipher_hash"]),
            r["generation"],
            signature(r["signature"]),
        )

    def publish(self, nonce, ids, fault=None):
        with self.phase("public-record-publication", nonce=nonce, count=len(ids)):
            packets = []
            for id in ids:
                packets.extend(
                    self.parallel(
                        lambda d: d.call(
                            "make_record",
                            nonce=nonce,
                            recipient=id,
                            pk=self.keys[id]["enc"],
                            mode="release",
                            fault=(fault or {}).get(d.id, ""),
                        ),
                        self.dealers,
                    )
                )
            self.publish_state_blobs(nonce)
            groups = []
            group = []
            size = 13
            for packet in packets:
                length = (
                    self.native.call("encode_payload", value=packet["record"])["length"]
                    - 8
                )
                if size + length > 4095 * 31 - 8:
                    assert group
                    groups.append(group)
                    group = []
                    size = 13
                group.append(packet)
                size += length
            if group:
                groups.append(group)
            for at, group in enumerate(groups):
                tree = self.native.call("merkle", values=[p["digest"] for p in group])
                encoded = self.native.call(
                    "encode_payload", value=[p["record"] for p in group]
                )
                blob = self.native.call(
                    "blob", root=tree["root"], body=encoded["bytes"]
                )
                assert self.native.call("decode_payload", bytes=encoded["bytes"]) == [
                    p["record"] for p in group
                ]
                kzg = b"".join(
                    raw(blob[k])
                    for k in ["versioned_hash", "z", "y", "commitment", "proof"]
                )
                self.tx(
                    self.ledger.functions.publish(
                        raw(nonce),
                        0,
                        kzg,
                        [self.metadata(p) for p in group],
                        [opening(p) for p in tree["openings"]],
                    ),
                    "admit-blob-records",
                    blobs=[blob],
                )
                save(self.out / f"blob-{nonce}-{at}.json", blob)
                for archive in self.archives:
                    archive.call(
                        "put_blob", versioned_hash=blob["versioned_hash"], blob=blob
                    )
                compact = dict(blob)
                compact["blob"] = ""
                compact["blob_proof"] = ""
                for p, path in zip(group, tree["openings"]):
                    r = p["record"]
                    archived = dict(record=r, opening=path, blob=compact)
                    key = (nonce, r["recipient"], r["dealer"])
                    self.records[key] = dict(packet=p, archived=archived)
                    for archive in self.archives:
                        archive.call(
                            "put",
                            nonce=nonce,
                            recipient=r["recipient"],
                            dealer=r["dealer"],
                            archived=archived,
                        )
            self.last_packets = packets

    def publish_state_blobs(self, nonce):
        if self.ledger.functions.stateBlobCount(raw(nonce)).call():
            return
        manifests = self.parallel(
            lambda d: d.call("state_manifest", nonce=nonce), self.dealers
        )
        roots = manifests[0]["roots"]
        assert all(m["roots"] == roots for m in manifests)
        self.tx(
            self.ledger.functions.certifyStateBlobs(
                raw(nonce),
                [raw(r) for r in roots],
                [d.id for d in self.dealers],
                [signature(m["signature"]) for m in manifests],
            ),
            "certify-state-blob-manifest",
        )
        packed = self.native.call("state_blobs", state=self.states[nonce])
        blobs = packed["blobs"]
        assert len(blobs) == len(roots)
        for index, blob in enumerate(blobs):
            assert blob["y"] == roots[index]
            kzg = b"".join(
                raw(blob[k])
                for k in ["versioned_hash", "z", "y", "commitment", "proof"]
            )
            self.tx(
                self.ledger.functions.publishStateBlob(raw(nonce), index, 0, kzg),
                "publish-state-commitment-blob",
                blobs=[blob],
            )
            save(self.out / f"state-blob-{nonce}-{index}.json", blob)
            for archive in self.archives:
                archive.call(
                    "put_blob", versioned_hash=blob["versioned_hash"], blob=blob
                )
        for archive in self.archives:
            archive.call("put_state_blobs", nonce=nonce, blobs=blobs)
        save(
            self.out / f"state-publication-{nonce}.json",
            dict(
                nonce=nonce,
                blobs=len(blobs),
                payload_bytes=packed["payload_bytes"],
                roots=roots,
                encoding="VESSBIN1",
            ),
        )
        assert self.ledger.functions.stateBlobsPosted(raw(nonce)).call() == len(blobs)

    def commit(self, nonce, online, crash=None):
        if not self.ledger.functions.stateBlobCount(raw(nonce)).call():
            with self.phase("public-record-publication", nonce=nonce, count=0):
                self.publish_state_blobs(nonce)
        with self.phase("commit-and-install", nonce=nonce, count=len(online)):
            source = self.states[nonce]["source"]
            log = self.ledger.functions.logs(raw(source)).call()
            self.tx(
                self.ledger.functions.commit(raw(nonce), log[0] + 1, log[1]), "commit"
            )
            for id in online:
                p = self.participants[id]
                if crash and id == crash[0]:
                    try:
                        p.call("commit", nonce=nonce, crash=crash[1])
                    except (EOFError, ConnectionError, OSError):
                        pass
                    else:
                        raise AssertionError("crash hook did not crash")
                    p.restart()
                result = p.call("commit", nonce=nonce)
                assert result["installed"]
            self.parallel(lambda d: d.call("commit", nonce=nonce), self.dealers)

    def recover_one(self, nonce, id, delayed=None):
        started = time.perf_counter_ns()
        p = self.participants[id]
        self.peers(p, self.archives)
        for archive in self.archives:
            if archive.proc.poll() is None:
                self.peers(archive, [p])
        self.public_state(p, nonce)
        admitted = [
            j
            for j in range(1, self.n + 1)
            if self.ledger.functions.admission(raw(nonce), id, j).call()[0] != ZERO
        ]
        result = p.call(
            "recover_archives",
            nonce=nonce,
            dealers=admitted,
            archives=[a.id for a in self.archives],
            delays={f"{a}-{j}": d for (a, j), d in (delayed or {}).items()},
        )
        assert result["ready"]
        p.call("commit", nonce=nonce)
        return dict(
            id=id,
            nonce=nonce,
            **result,
            complete_with_state_and_install_ns=time.perf_counter_ns() - started,
        )

    def recover(self, nonce, ids):
        with self.phase("archive-recovery", nonce=nonce, count=len(ids)):
            results = self.parallel(lambda id: self.recover_one(nonce, id), ids)
            save(self.out / f"recovery-{nonce}.json", results)
        return results

    def reconstruct(self, nonce, ids=None):
        st = self.states[nonce]
        ids = ids or sorted(self.participants)[: st["t"]]
        with self.phase("reconstruction", nonce=nonce, count=len(ids)):
            for id in ids:
                self.peers(self.participants[id], [self.owner])
            self.peers(self.owner, [self.participants[id] for id in ids])
            result = self.owner.call(
                "pull_reconstruction", nonce=nonce, participants=ids
            )
            assert result["same_secret"]
            self.reconstructions.append(result)
            save(self.out / "reconstructions.json", self.reconstructions)
        return result

    def close(self):
        metrics = []
        for p in self.processes:
            try:
                metrics.append(p.metrics())
            except Exception as e:
                metrics.append(dict(role=p.role, id=p.id, error=str(e)))
        save(self.out / "process_metrics.json", metrics)
        for p in reversed(self.processes):
            p.close()
        self.pool.shutdown()
        self.native.close()
        self.chain.close()


def run(args):
    soft, hard = resource.getrlimit(resource.RLIMIT_NOFILE)
    resource.setrlimit(resource.RLIMIT_NOFILE, (min(hard, max(soft, 20000)), hard))
    exp = None
    started = time.perf_counter_ns()
    try:
        exp = Experiment(
            args.out,
            args.n,
            args.k,
            args.f,
            args.delta,
            args.policy == "cumulative",
            args.workers,
        )
        ids = list(range(1, args.participants + 1))
        offline = ids[-args.offline :] if args.offline else []
        online = [i for i in ids if i not in offline]
        root = exp.generation("initial", None, args.threshold, 0, 1)
        exp.enroll(ids, root)
        exp.reconstruct(root)
        previous = root
        history = []
        for epoch in range(1, args.epochs + 1):
            if epoch >= 3:
                offline = []
                online = ids.copy()
            fmt = (
                1
                if args.format == "snapshot" or (args.format == "mixed" and epoch == 2)
                else 0
            )
            threshold = args.grown_threshold if epoch >= 2 else args.threshold
            nonce = exp.generation(
                f"epoch-{epoch}", previous, threshold, epoch, fmt, offline, ids
            )
            history.append(nonce)
            exp.reserve(nonce, ids, offline)
            exp.deliver(nonce, online)
            exp.publish(nonce, offline)
            exp.commit(
                nonce,
                online,
                crash=(online[0], "after_persist")
                if args.crash and epoch == 1
                else None,
            )
            if epoch == 2 or args.epochs == 1:
                missed = history.copy()
                snapshots = [
                    i
                    for i, record in enumerate(missed)
                    if exp.states[record]["format"] == 1
                ]
                start = snapshots[-1] if snapshots else 0
                with exp.phase(
                    "catch-up",
                    missed_epochs=len(missed),
                    processed_epochs=len(missed) - start,
                    skipped_epochs=start,
                    count=len(offline),
                ):
                    for record in missed[start:]:
                        exp.recover(record, offline)
            exp.reconstruct(nonce, online[:threshold])
            if epoch == 1:
                for d in exp.dealers:
                    rotated = d.call("rotate_record_key")
                    exp.tx(
                        exp.ledger.functions.rotateDealer(d.id, point(rotated["pk"])),
                        "rotate-record-key",
                    )
            if epoch == 1 and args.growth:
                new = list(
                    range(args.participants + 1, args.participants + args.growth + 1)
                )
                exp.enroll(new, nonce)
                ids += new
                online += new
            previous = nonce
        save(
            exp.out / "summary.json",
            dict(
                status="pass",
                kind="actual-native-mTLS-Ethereum-KZG",
                parameters=vars(args),
                wall_ns=time.perf_counter_ns() - started,
                reconstructions=exp.reconstructions,
                phases=len(exp.events),
                receipts=len(exp.chain.receipts),
            ),
        )
    except Exception as e:
        Path(args.out).mkdir(parents=True, exist_ok=True)
        save(
            Path(args.out) / "failure.json",
            dict(error=str(e), traceback=traceback.format_exc()),
        )
        raise
    finally:
        if exp:
            exp.close()


if __name__ == "__main__":
    p = argparse.ArgumentParser()
    p.add_argument("--out", default=str(ROOT / "results/real_smoke"))
    p.add_argument("--n", type=int, default=4)
    p.add_argument("--k", type=int, default=2)
    p.add_argument("--f", type=int, default=1)
    p.add_argument("--delta", type=int, default=1)
    p.add_argument(
        "--policy", choices=["cumulative", "per-attempt"], default="cumulative"
    )
    p.add_argument("--participants", type=int, default=8)
    p.add_argument("--threshold", type=int, default=4)
    p.add_argument("--grown-threshold", type=int, default=5)
    p.add_argument("--growth", type=int, default=2)
    p.add_argument("--offline", type=int, default=1)
    p.add_argument("--epochs", type=int, default=3)
    p.add_argument("--workers", type=int, default=8)
    p.add_argument(
        "--format", choices=["difference", "snapshot", "mixed"], default="difference"
    )
    p.add_argument("--crash", action="store_true")
    run(p.parse_args())
