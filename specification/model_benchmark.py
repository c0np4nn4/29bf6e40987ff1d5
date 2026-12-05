import argparse
from contextlib import contextmanager
from dataclasses import replace
import csv
import hashlib
import json

import os
from pathlib import Path
import platform
import random
import resource
import statistics
import subprocess
import sys
import time
from datetime import datetime, timezone

from field import P, bev, brow, peval, psub
from shiftcheck import Run
from ledger import Ledger, Participant
from recovery import recover
from protocol import (
    Registry,
    GenerationComplaints,
    commitments,
    verified_combine,
    reconstruct,
    catch_up,
)
from accountability import (
    Archive,
    digest,
    encode,
    trace,
    evaluation_dispute,
    plaintext_dispute,
    availability_dispute,
)

ROOT = Path(__file__).resolve().parent


class Recorder:
    def __init__(self, config):
        self.config, self.phases, self.events = config, [], []
        self.counters = {}
        self.start = time.perf_counter_ns()
        self.cpu = time.process_time_ns()

    def add(self, key, value=1):
        self.counters[key] = self.counters.get(key, 0) + value

    def event(self, kind, **details):
        self.events.append(
            dict(
                sequence=len(self.events),
                elapsed_ns=time.perf_counter_ns() - self.start,
                kind=kind,
                **details,
            )
        )

    @contextmanager
    def phase(self, name, epoch, **details):
        wall, cpu = time.perf_counter_ns(), time.process_time_ns()
        yield
        self.phases.append(
            dict(
                phase=name,
                epoch=epoch,
                wall_ns=time.perf_counter_ns() - wall,
                cpu_ns=time.process_time_ns() - cpu,
                **details,
            )
        )


def workload(config):
    nD, kD, fD = config["committee"]
    N = config["N"]
    t = config["thresholds"]
    offline = set(range(1, config["offline"] + 1))
    out = []
    for e in range(4):
        fmt = (
            ("diff", "snap", "diff")[e - 1]
            if config["scenario"] == "mixed" and e
            else config["fmt"]
        )
        common = dict(
            t=t[e],
            delta=1,
            Q=list(range(nD)),
            S=list(range(kD)),
            D=set(),
            C=set(),
            Pexp=set(),
            O=offline.copy() if e in (1, 2) else set(),
            fmt=fmt,
            epoch=e,
            N=N[e],
        )
        if e == 2 and config["scenario"] == "abort":
            out.append(dict(common, name="a2", parent="s1", status="aborted"))
        if config["scenario"] == "complaints" and e:
            common["Q"] = list(range(nD - 1))
        out.append(
            dict(
                common,
                name=f"s{e}",
                parent=f"s{e - 1}" if e else None,
                status="committed" if e else "init",
            )
        )
    return out


def run_model(config):
    if not __debug__:
        raise RuntimeError("assertions must be enabled")
    r = Recorder(config)
    rng = random.Random(config["seed"])
    alpha = rng.randrange(1, P)
    nD, kD, fD = config["committee"]
    cfg = workload(config)
    with r.phase("randomness_setup", -1):
        R = Run(cfg, nD, kD, alpha).fresh(rng)
    states, Cs, rows, people, ledgers, certs, chain = {}, {}, {}, {}, {}, {}, []
    archive = Archive(nD)
    registry = Registry("s0")
    scenario = config["scenario"]
    offline = set(range(1, config["offline"] + 1))
    admitted_count = (
        nD if scenario in ("unavailable", "overbound", "cancel") else nD - fD
    )

    def make_state(st):
        name, e = st["name"], st["epoch"]
        with r.phase("generation_qualification", e, attempt=name):
            complaints = GenerationComplaints(nD, fD, kD, 10)
            if scenario == "complaints" and e:
                complaints.complain_missing(0, nD - 1)
                assert complaints.answer(0, nD - 1, "ideal-ciphertext-only", True, 9)
                assert (
                    complaints.complain_invalid(nD - 1, True, False) == "DISQUALIFIED"
                )
            Q, S = complaints.close(11)
            assert Q == st["Q"] and S == st["S"]
            r.event("generation_qualified", attempt=name, Q=Q, S=S)
        with r.phase("generation", e, attempt=name):
            result = Run([st], nD, kD, alpha).execute(R, initial=states)
            states[name] = result[name]
            assert (
                states[name]["A"][0][0] == R["s"] and states[name]["M"][0][0] == R["r0"]
            )
        with r.phase("commitments_and_rows", e, attempt=name):
            Cs[name] = commitments(states[name], alpha)
            rows[name] = [
                (
                    brow(states[name]["A"], j + 1),
                    brow(states[name]["M"], j + 1),
                    brow(Cs[name], j + 1),
                )
                for j in range(nD)
            ]
            r.add("commitment_model_json_bytes", len(encode(Cs[name])))
            r.add(
                "dealer_row_model_json_bytes",
                sum(len(encode(x[:2])) for x in rows[name]),
            )
        r.event(
            "state_generated",
            state=name,
            threshold=st["t"],
            n_participants=st["N"],
            commitment_digest=digest(Cs[name]),
            status=st["status"],
        )

    def private_pair(name, i, src=None):
        parts = []
        for j in range(kD):
            A, M, C = rows[name][j]
            v, rho = peval(A, i), peval(M, i)
            if src is not None:
                v = (v - peval(rows[src][j][0], i)) % P
                rho = (rho - peval(rows[src][j][1], i)) % P
            parts.append((j, v, rho))
        expected = lambda j: (
            (peval(rows[name][j][2], i) - (peval(rows[src][j][2], i) if src else 0)) % P
        )
        target = (bev(Cs[name], 0, i) - (bev(Cs[src], 0, i) if src else 0)) % P
        pair = verified_combine(parts, kD, nD, alpha, expected, target)
        r.add("private_partials_verified", kD)
        r.add("private_partial_model_json_bytes", len(encode((name, i, parts))))
        return pair

    def issue(i, name, e, reissue=False):
        status = registry.begin(
            i,
            f"participant-{i}-epoch-{e}-reissue-{reissue}",
            name,
            registry.clock + 100,
            reissue=reissue,
        )
        assert status == "OK", status
        pair = private_pair(name, i)
        assert registry.finish(i, name, pair, alpha, bev(Cs[name], 0, i)) == "OK"
        people[i] = Participant(name, e, *pair)
        r.add("reissued" if reissue else "issued")
        r.event("reissued" if reissue else "issued", recipient=i, state=name)

    make_state(cfg[0])
    with r.phase("initial_issuance", 0):
        for i in range(1, cfg[0]["N"] + 1):
            issue(i, "s0", 0)

    def recover_one(st, i, force_available=False):
        name, src, fmt, e = st["name"], st["parent"], st["fmt"], st["epoch"]
        Ctarget, Csource = Cs[name], Cs[src]
        target = (bev(Ctarget, 0, i) - (bev(Csource, 0, i) if fmt == "diff" else 0)) % P
        Xz = lambda j: (
            (
                peval(rows[name][j][2], i)
                - (peval(rows[src][j][2], i) if fmt == "diff" else 0)
            )
            % P
        )
        records = {j: archive.records[src, name, j, i] for j in range(admitted_count)}
        faults = (
            fD
            if scenario in ("evaluation", "opening", "pop", "unavailable", "overbound")
            else (2 if scenario == "cancel" else 0)
        )
        unavailable = (
            admitted_count - fD - kD + (scenario == "overbound")
            if scenario in ("unavailable", "overbound") and not force_available
            else 0
        )
        hidden = (
            set(list(range(faults, admitted_count))[-unavailable:])
            if unavailable
            else set()
        )
        order = [j for j in range(admitted_count) if j not in hidden]
        rest = [j for j in order if j >= faults]
        rng.shuffle(rest)
        if scenario == "cancel":
            rest.sort()
        order = [j for j in order if j < faults] + rest
        rec = {}
        reads_before = r.counters.get("archive_records_decrypted", 0)

        def responses():
            for pos, j in enumerate(order):
                record = records[j]
                opening = archive.opening(record)
                if pos == 0:
                    forged = replace(record, ciphertext="forged")
                    assert not archive.anchored(forged, opening)
                    r.add("archive_mismatching_answers")
                    yield "mismatch", j
                assert archive.anchored(record, opening)
                r.add("archive_records_decrypted")
                r.add(
                    "archive_response_model_json_bytes",
                    len(encode((record.wire(), opening))),
                )
                v, rho = archive.decrypt(record)
                rec[j] = (v, rho, record.E, record.pop)
                r.event(
                    "archive_response",
                    attempt=name,
                    recipient=i,
                    dealer=j,
                    key_generation=record.key_generation,
                    pop=record.pop,
                    opening_valid=(v + alpha * rho) % P == record.E,
                    evaluation_valid=record.E == Xz(j),
                )
                yield "ok", j
                yield "ok", j

        with r.phase(
            "recovery_one", e, attempt=name, recipient=i, restored=force_available
        ):
            pair, reads, phase, mismatches = recover(
                rec, responses(), kD, alpha, target, Xz, list(range(1, nD + 1))
            )
        assert reads == r.counters.get("archive_records_decrypted", 0) - reads_before
        r.add("recovery_reads", reads)
        r.add("recovery_calls")
        r.add("localization_calls", phase == "localization")
        r.event(
            "recovery_result",
            attempt=name,
            recipient=i,
            success=pair is not None,
            reads=reads,
            bound=kD + fD,
            phase=phase,
            mismatches=mismatches,
            unavailable=unavailable,
            admitted=admitted_count,
            tolerance=admitted_count - fD - kD,
            restored=force_available,
        )
        if pair is None:
            assert scenario == "overbound" and not force_available
            r.add("expected_unavailability_failures")
            return None
        wanted = (bev(states[name]["A"], 0, i), bev(states[name]["M"], 0, i))
        if fmt == "diff":
            wanted = tuple(
                (v - bev(states[src][key], 0, i)) % P
                for v, key in zip(wanted, ("A", "M"))
            )
        assert pair == wanted
        assert reads <= kD + fD
        if faults == 0 or scenario == "cancel":
            assert reads == kD and phase == "aggregate"
        r.add("recovery_successes")
        return pair

    for st in cfg[1:]:
        name, src, e, fmt = st["name"], st["parent"], st["epoch"], st["fmt"]
        if src not in ledgers:
            parent = next(x for x in cfg if x["name"] == src)
            ledgers[src] = Ledger(
                parent["t"],
                1,
                parent["O"],
                config["policy"],
                nD=nD,
                fD=fD,
                registry=registry,
                source=src,
            )
        l = ledgers[src]
        assert l.precheck(st["t"], st["O"], len(people)) == "OK"
        make_state(st)
        online = tuple(i for i in people if i not in st["O"])
        before_attempt = {
            i: (p.disk["sid"], p.disk["epoch"], p.disk["v"], p.disk["rho"])
            for i, p in people.items()
        }
        with r.phase("reservation", e, attempt=name):
            command = (
                "reserve",
                l.rev + 1,
                l.root,
                name,
                digest(Cs[name]),
                st["t"],
                tuple(sorted(st["O"])),
                online,
                fmt,
            )
            if scenario == "abort":
                assert l.submit(command, crash_after_persist=True)[0] == "CRASH"
                r.add("model_ledger_restarts")
                status, cert = l.submit(command)
                assert status == "IDEMPOTENT"
            else:
                status, cert = l.submit(command)
                assert status == "OK"
            certs[name] = cert
        for i, p in people.items():
            p.trust_state(name, e, alpha, bev(Cs[name], 0, i))
        with r.phase("private_refresh_verify_stage", e, attempt=name):
            for i in online:
                assert l.deliver(name, i)
                pair = private_pair(name, i, src if fmt == "diff" else None)
                assert people[i].stage(name, src, name, e, fmt, *pair)
                assert people[i].disk["sid"] == src
                r.add("private_tokens_staged")
        with r.phase("record_build_admit", e, attempt=name):
            token_rows = [
                psub(rows[name][j][2], rows[src][j][2])
                if fmt == "diff"
                else rows[name][j][2]
                for j in range(nD)
            ]
            archive.bind(src, name, fmt, [digest(row) for row in token_rows])
            for i in sorted(st["O"]):
                for j in range(admitted_count):
                    v, rho = peval(rows[name][j][0], i), peval(rows[name][j][1], i)
                    if fmt == "diff":
                        v, rho = (
                            (v - peval(rows[src][j][0], i)) % P,
                            (rho - peval(rows[src][j][1], i)) % P,
                        )
                    E, pop = peval(token_rows[j], i), True
                    if j < fD and scenario in (
                        "evaluation",
                        "unavailable",
                        "overbound",
                    ):
                        v = (v + j + 1) % P
                        E = (E + j + 1) % P
                    elif j < fD and scenario == "opening":
                        v = (v + 1) % P
                    elif j < fD and scenario == "pop":
                        pop = False
                    elif j < 2 and scenario == "cancel":
                        v, E = (v + 1) % P, (E + 1) % P
                    record = archive.issue(
                        src, name, fmt, j, i, digest(token_rows[j]), v, rho, E, pop
                    )
                    assert archive.admit(l, cert, record)
                    r.add("records_admitted")
                    r.add("record_model_json_bytes", len(encode(record.wire())))
        if st["status"] == "aborted":
            with r.phase("abort_and_erase", e, attempt=name):
                assert l.submit(("abort", l.rev + 1, l.root, name))[0] == "OK"
                for i, p in people.items():
                    assert p.on_abort(name) == "ABORTED"
                    assert name not in p.disk["staged"]
                    assert (
                        p.disk["sid"],
                        p.disk["epoch"],
                        p.disk["v"],
                        p.disk["rho"],
                    ) == before_attempt[i]
                r.add("aborted_attempts")
            r.event("attempt_aborted", attempt=name, charged=sorted(l.charged()))
            continue
        deferred = online[-1] if scenario == "defer" else None
        with r.phase("ack_commit_anchor", e, attempt=name):
            for i in online:
                if i != deferred:
                    assert l.ack(name, i)
            if deferred is not None:
                assert l.submit(("commit", l.rev + 1, l.root, name))[0] == "ACK_MISSING"
                assert l.submit(("defer", l.rev + 1, l.root, name, deferred))[0] == "OK"
                r.add("deferred_participants")
            if scenario == "pending":
                assert (
                    registry.begin(
                        900000 + e, f"pending-key-{e}", src, registry.clock + 1
                    )
                    == "OK"
                )
                assert (
                    l.submit(("commit", l.rev + 1, l.root, name))[0]
                    == "ISSUANCE_PENDING"
                )
                registry.tick(registry.clock + 1)
                r.add("pending_commit_blocks")
            assert l.submit(("commit", l.rev + 1, l.root, name))[0] == "OK"
            archive.freeze(l, name)
            registry.advance(name)
            l.invariants()
        chain.append(st)
        r.event(
            "attempt_committed",
            attempt=name,
            epoch=e,
            fmt=fmt,
            charged=sorted(l.charged()),
            public_recipients=sorted(st["O"]),
            served=len(l.att[name]["serve"] | l.att[name]["O"]),
        )
        with r.phase("online_install", e, attempt=name):
            for i in online:
                if i == deferred:
                    people[i].disk["staged"].pop(name, None)
                    continue
                if scenario == "abort":
                    assert people[i].on_commit(name, crash="after") == "CRASH"
                    r.add("model_participant_restart_points")
                    people[i].on_commit(name)
                else:
                    assert people[i].on_commit(name) == "OK"
                assert people[i].disk["sid"] == name
                r.add("installed_tokens")
        if deferred is not None:
            with r.phase("deferred_reissuance", e):
                issue(deferred, name, e, reissue=True)
        if e == 1:
            with r.phase("dealer_key_rotation", e):
                for j in range(nD):
                    archive.rotate(j)
            r.event("dealer_keys_rotated", generations=archive.generations[:])
        with r.phase("joining_participant_issuance", e):
            for i in range(len(people) + 1, st["N"] + 1):
                issue(i, name, e)
        if e == 2:
            group_start = time.perf_counter_ns()
            for i in sorted(offline):
                begin = time.perf_counter_ns()

                def fetch(a):
                    pair = recover_one(a, i)
                    if pair is None:
                        pair = recover_one(a, i, force_available=True)
                    return pair

                applied = catch_up(people[i], chain, fetch)
                r.add("offline_installs", len(applied))
                r.add("missed_transitions_skipped", 2 - len(applied))
                assert people[i].disk["sid"] == name
                assert catch_up(people[i], chain, fetch) == []
                r.event(
                    "catch_up_complete",
                    recipient=i,
                    applied=applied,
                    wall_ns=time.perf_counter_ns() - begin,
                )
            r.counters["sequential_recovery_group_wall_ns"] = (
                time.perf_counter_ns() - group_start
            )
        with r.phase("secret_reconstruction", e):
            available = [
                (i, p.disk["v"], p.disk["rho"])
                for i, p in people.items()
                if p.disk["sid"] == name
            ]
            rng.shuffle(available)
            assert reconstruct(available, st["t"], Cs[name], alpha) == (R["s"], R["r0"])
            r.add("secret_reconstructions")
        with r.phase("correctness_audit", e):
            for i, p in people.items():
                state = states[p.disk["sid"]]
                assert (p.disk["v"], p.disk["rho"]) == (
                    bev(state["A"], 0, i),
                    bev(state["M"], 0, i),
                )
                r.add("exact_share_checks")

    last = next(st for st in cfg if st["name"] == "s2")
    i, j = min(offline), 0
    record = archive.records[last["parent"], "s2", j, i]
    row = (
        psub(rows["s2"][j][2], rows["s1"][j][2])
        if last["fmt"] == "diff"
        else rows["s2"][j][2]
    )
    with r.phase("accountability", 2):
        opening = archive.opening(record)
        assert archive.anchored(record, opening)
        pair = archive.decrypt(record)
        verdict = plaintext_dispute(archive, record, opening, alpha, pair, True)
        expected = (
            "DEALER_LOSES" if scenario in ("opening", "pop") else "CLAIMANT_LOSES"
        )
        assert verdict == expected
        honest = trace(row, i)
        if record.E != honest[-1]:
            dealer = honest[:-1] + [record.E]
            claimant = honest
            expected_loser = "dealer"
        else:
            dealer = honest
            claimant = honest[:-1] + [(honest[-1] + 1) % P]
            expected_loser = "claimant"
        dispute = evaluation_dispute(
            row, i, record.E, dealer, claimant, record.row_digest
        )
        assert dispute["losers"] == [expected_loser]
        assert dispute["rounds"] <= (len(row) - 1).bit_length()
        assert (
            availability_dispute(
                archive, "s2", i, j, last["O"], 10, (record, opening), 9
            )
            == "RESOLVED_SERVICE_FEE"
        )
        assert (
            availability_dispute(archive, "s2", i, j, last["O"], 10, now=11)
            == "NONRESPONSE_AFTER_DEADLINE"
        )
        r.event(
            "disputes",
            plaintext_verdict=verdict,
            evaluation=dispute,
            availability="RESOLVED_SERVICE_FEE",
            unavailable="NONRESPONSE_AFTER_DEADLINE",
        )
        r.counters["bisection_rounds"] = dispute["rounds"]
        r.counters["bisection_openings"] = dispute["openings"]
    with r.phase("generation_complaint_checks", -1):
        c = GenerationComplaints(nD, fD, kD, 10)
        c.complain_missing(0, nD - 1)
        assert c.answer(0, nD - 1, "ideal-signed-ciphertext", True, 9)
        assert c.complain_invalid(0, False, False) == "VOID"
        c.complain_invalid(nD - 1, True, False)
        Q, S = c.close(11)
        assert len(Q) >= nD - fD and S == Q[:kD]
        r.event("generation_complaints", Q=Q, S=S, public_plaintexts=0)
    with r.phase("retained_model_storage_measurement", -1):
        r.counters["archive_retained_model_json_bytes"] = len(
            encode([x.wire() for x in archive.records.values()])
        )
        r.counters["registry_model_json_bytes"] = len(encode(registry.entries))
        r.counters["ledger_log_model_json_bytes"] = sum(
            len(encode(l.disk)) for l in ledgers.values()
        )
        r.counters["participant_share_model_json_bytes"] = sum(
            len(encode({k: p.disk[k] for k in ("sid", "epoch", "v", "rho", "n")}))
            for p in people.values()
        )
    for i, p in people.items():
        assert p.disk["sid"] == "s3"
    return dict(
        config=config,
        status="pass",
        scope="ideal_functional_model",
        total_wall_ns=time.perf_counter_ns() - r.start,
        total_cpu_ns=time.process_time_ns() - r.cpu,
        counters=r.counters,
        phases=r.phases,
        events=r.events,
    )


def quantile(xs, q):
    xs = sorted(xs)
    position = (len(xs) - 1) * q
    low = int(position)
    return xs[low] + (xs[min(low + 1, len(xs) - 1)] - xs[low]) * (position - low)


def stats(values):
    rng = random.Random(933)
    means = [statistics.mean(rng.choices(values, k=len(values))) for _ in range(2000)]
    return dict(
        n=len(values),
        mean=statistics.mean(values),
        median=statistics.median(values),
        min=min(values),
        max=max(values),
        p95=quantile(values, 0.95),
        stdev=statistics.stdev(values) if len(values) > 1 else 0,
        mean_ci95_bootstrap=[quantile(means, 0.025), quantile(means, 0.975)],
    )


def configurations(suite):
    configs = []
    if suite in ("paper", "all"):
        for w, thresholds, off in [
            ("constant128", [128] * 4, 1),
            ("grow160", [128, 128, 160, 160], 1),
            ("offline16", [128, 128, 160, 160], 16),
        ]:
            for committee in [(4, 2, 1), (7, 3, 2), (13, 5, 4)]:
                for policy in ("cum", "per"):
                    for fmt in ("diff", "snap"):
                        configs.append(
                            dict(
                                label=f"{w}-d{committee[0]}-{policy}-{fmt}",
                                scenario="normal",
                                N=[1024, 1024, 1280, 1280],
                                thresholds=thresholds,
                                offline=off,
                                committee=committee,
                                policy=policy,
                                fmt=fmt,
                            )
                        )
    if suite in ("faults", "all", "smoke"):
        scenarios = (
            "normal",
            "evaluation",
            "opening",
            "pop",
            "unavailable",
            "overbound",
            "cancel",
            "abort",
            "mixed",
            "defer",
            "complaints",
            "pending",
            "threshold_down",
        )
        if suite == "smoke":
            scenarios = ("normal", "mixed", "overbound")
        for scenario in scenarios:
            for policy in ("cum", "per"):
                for fmt in ("diff", "snap"):
                    configs.append(
                        dict(
                            label=f"{scenario}-d7-{policy}-{fmt}",
                            scenario=scenario,
                            N=[32, 32, 40, 40],
                            thresholds=[10, 10, 8, 8]
                            if scenario == "threshold_down"
                            else [8, 8, 10, 10],
                            offline=3,
                            committee=(7, 3, 2),
                            policy=policy,
                            fmt=fmt,
                        )
                    )
    return configs


def run_child(command, stdout, stderr):
    begin = time.perf_counter_ns()
    with open(stdout, "w") as out, open(stderr, "w") as err:
        p = subprocess.Popen(command, cwd=ROOT, stdout=out, stderr=err)
        _, status, usage = os.wait4(p.pid, 0)
        p.returncode = os.waitstatus_to_exitcode(status)
    return dict(
        exit_code=p.returncode,
        process_wall_ns=time.perf_counter_ns() - begin,
        user_cpu_s=usage.ru_utime,
        system_cpu_s=usage.ru_stime,
        peak_rss_kib=usage.ru_maxrss,
        voluntary_context_switches=usage.ru_nvcsw,
        involuntary_context_switches=usage.ru_nivcsw,
        minor_page_faults=usage.ru_minflt,
        major_page_faults=usage.ru_majflt,
        filesystem_inputs=usage.ru_inblock,
        filesystem_outputs=usage.ru_oublock,
    )


def source_hashes():
    files = [
        *ROOT.glob("*.py"),
        *ROOT.glob("tests/*.py"),
        *(ROOT.parent / "ledger-check/src").glob("*.rs"),
        ROOT / "expected_output.txt",
        ROOT.parent / "ledger-check/Cargo.lock",
        ROOT.parent / "ledger-check/Cargo.toml",
    ]
    return {
        str(p.relative_to(ROOT.parent)): hashlib.sha256(p.read_bytes()).hexdigest()
        for p in sorted(files)
    }


def summarize(out):
    results = [
        json.loads(p.read_text()) for p in sorted((out / "trials").glob("*.json"))
    ]
    grouped = {}
    for result in results:
        if result["config"]["warmup"]:
            continue
        grouped.setdefault(result["config"]["label"], []).append(result)
    summary = {}
    phase_rows, event_rows, counter_rows = [], [], []
    for label, group in grouped.items():
        metrics = {
            "total_wall_ns": stats([x["total_wall_ns"] for x in group]),
            "total_cpu_ns": stats([x["total_cpu_ns"] for x in group]),
            "peak_rss_kib": stats([x["resources"]["peak_rss_kib"] for x in group]),
        }
        for key in sorted(set().union(*(x["counters"].keys() for x in group))):
            metrics[key] = stats([x["counters"].get(key, 0) for x in group])
        for phase in sorted(set(p["phase"] for x in group for p in x["phases"])):
            for clock in ("wall_ns", "cpu_ns"):
                metrics[f"phase.{phase}.{clock}"] = stats([
                    sum(p[clock] for p in x["phases"] if p["phase"] == phase)
                    for x in group
                ])
        summary[label] = dict(
            config=group[0]["config"], trials=len(group), metrics=metrics
        )
    for x in results:
        c = x["config"]
        common = dict(
            trial=c["trial"], label=c["label"], warmup=c["warmup"], seed=c["seed"]
        )
        phase_rows.extend(dict(common, **p) for p in x["phases"])
        event_rows.extend(dict(common, **e) for e in x["events"])
        counter_rows.append(
            dict(
                common,
                total_wall_ns=x["total_wall_ns"],
                total_cpu_ns=x["total_cpu_ns"],
                **x["counters"],
                **x["resources"],
            )
        )

    def write_csv(name, records):
        keys = sorted(set().union(*(r.keys() for r in records))) if records else []
        with (out / name).open("w") as f:
            w = csv.DictWriter(f, fieldnames=keys)
            w.writeheader()
            w.writerows(records)

    write_csv("phases.csv", phase_rows)
    write_csv("trials.csv", counter_rows)
    with (out / "events.jsonl").open("w") as f:
        for row in event_rows:
            f.write(json.dumps(row, sort_keys=True) + "\n")
    (out / "summary.json").write_text(json.dumps(summary, indent=2) + "\n")
    lines = [
        "# Measured end-to-end results",
        "",
        "Scope: single-process ideal functional model, plus separate native Rust file/crash schedules.",
        "Model time includes instrumentation and correctness checks. No real encryption, WAN, chain or gas measurement.",
        "Each model trial has a fresh process; warmups excluded. Finite repetitions give descriptive tail estimates; consult n and the raw samples.",
        "",
        "| Workload | n | median wall (s) | p95 (s) | mean 95% bootstrap CI (s) | median peak RSS (MiB) |",
        "|---|---:|---:|---:|---|---:|",
    ]
    for label, x in sorted(summary.items()):
        m = x["metrics"]
        s = m["total_wall_ns"]
        ci = s["mean_ci95_bootstrap"]
        lines.append(
            f"| {label} | {x['trials']} | {s['median'] / 1e9:.6f} | {s['p95'] / 1e9:.6f} | [{ci[0] / 1e9:.6f}, {ci[1] / 1e9:.6f}] | {m['peak_rss_kib']['median'] / 1024:.2f} |"
        )
    lines += [
        "",
        "All observations, phase timing, recovery reads, faults, key generations, dispute rounds,",
        "serialized model bytes and resource measurements are available in `trials/`, `phases.csv`,",
        "`trials.csv`, `events.jsonl`, and `summary.json`. See `../../E2E_METHODOLOGY.md` for definitions.",
        "",
    ]
    (out / "REPORT.md").write_text("\n".join(lines))
    return summary


def main():
    parser = argparse.ArgumentParser(description="Run reference-model benchmarks.")
    parser.add_argument("--worker", type=Path)
    parser.add_argument(
        "--suite", choices=["smoke", "faults", "paper", "all"], default="all"
    )
    parser.add_argument("--repeats", type=int, default=5)
    parser.add_argument("--warmups", type=int, default=1)
    parser.add_argument("--rust-repeats", type=int, default=20)
    parser.add_argument(
        "--out", type=Path, default=ROOT.parent / "results/model_benchmark"
    )
    parser.add_argument("--summarize", action="store_true")
    args = parser.parse_args()
    if not __debug__:
        parser.error("Python -O disables correctness oracles")
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    if args.worker:
        config = json.loads(args.worker.read_text())
        result = run_model(config)
        args.out.write_text(json.dumps(result, separators=(",", ":")) + "\n")
        return
    if args.summarize:
        summarize(args.out)
        return
    out = args.out.resolve()
    out.mkdir(parents=True, exist_ok=True)
    if (out / "manifest.json").exists():
        parser.error(
            "output already contains a manifest; choose a new --out to preserve prior measurements"
        )
    for subdir in ("configs", "trials", "logs", "rust"):
        (out / subdir).mkdir(exist_ok=True)
    manifest = dict(
        status="running",
        started_utc=datetime.now(timezone.utc).isoformat(),
        command=sys.argv,
        python=sys.version,
        platform=platform.platform(),
        cpu_count=os.cpu_count(),
        cpu_affinity=sorted(os.sched_getaffinity(0)),
        source_hashes=source_hashes(),
        field_prime=P,
        crypto_scope="ideal oracles; not production cryptography",
        network="none; synchronous local model and ordered response events",
        cpuinfo=Path("/proc/cpuinfo").read_text().split("\n\n")[0],
        meminfo=Path("/proc/meminfo").read_text(),
        toolchains={
            x: subprocess.check_output([x, "--version"], text=True).strip()
            for x in ("rustc", "cargo")
        },
    )

    def save():
        (out / "manifest.json").write_text(json.dumps(manifest, indent=2) + "\n")

    save()
    try:
        configs = configurations(args.suite)
        schedule = []
        for repeat in range(-args.warmups, args.repeats):
            batch = []
            for c in configs:
                c = dict(
                    c,
                    repetition=repeat,
                    warmup=repeat < 0,
                    seed=2027000
                    + (repeat + args.warmups) * 100000
                    + int(
                        digest({
                            k: c[k]
                            for k in (
                                "N",
                                "thresholds",
                                "offline",
                                "committee",
                                "scenario",
                            )
                        })[:8],
                        16,
                    ),
                )
                batch.append(c)
            random.Random(881 + repeat).shuffle(batch)
            schedule.extend(batch)
        for index, config in enumerate(schedule):
            config["trial"] = f"{index:04d}"
            path = out / "configs" / f"{index:04d}.json"
            path.write_text(json.dumps(config, indent=2) + "\n")
            result_path = out / "trials" / f"{index:04d}.json"
            usage = run_child(
                [
                    sys.executable,
                    "-B",
                    str(Path(__file__).resolve()),
                    "--worker",
                    str(path),
                    "--out",
                    str(result_path),
                ],
                out / "logs" / f"{index:04d}.stdout",
                out / "logs" / f"{index:04d}.stderr",
            )
            if usage["exit_code"]:
                raise RuntimeError(f"trial {index} failed; see logs/{index:04d}.stderr")
            result = json.loads(result_path.read_text())
            result["resources"] = usage
            result_path.write_text(json.dumps(result, separators=(",", ":")) + "\n")
            print(
                f"[{index + 1}/{len(schedule)}] {config['label']} warmup={config['warmup']} {result['total_wall_ns'] / 1e9:.3f}s",
                flush=True,
            )
            manifest["completed_trials"] = index + 1
            save()
        subprocess.run(
            [
                "cargo",
                "build",
                "--offline",
                "--release",
                "--manifest-path",
                str(ROOT.parent / "ledger-check/Cargo.toml"),
            ],
            check=True,
        )
        rust_rows = []
        for rep in range(-1, args.rust_repeats):
            stdout, stderr = out / "rust" / f"{rep}.csv", out / "rust" / f"{rep}.stderr"
            usage = run_child(
                [
                    str(ROOT.parent / "ledger-check/target/release/ledger-rs"),
                    "benchmark",
                ],
                stdout,
                stderr,
            )
            if usage["exit_code"]:
                raise RuntimeError("Rust benchmark failed")
            rows = list(csv.reader(stdout.read_text().splitlines()))
            assert len(rows) == 4 and sum(int(x[5]) for x in rows) == 72
            rust_rows.append(
                dict(
                    repetition=rep,
                    warmup=rep < 0,
                    resources=usage,
                    configurations=[
                        dict(
                            label=x[0],
                            wall_ns=int(x[1]),
                            verified_sigabrt=int(x[2]),
                            final_file_count=int(x[3]),
                            final_file_bytes=int(x[4]),
                            observations=int(x[5]),
                        )
                        for x in rows
                    ],
                )
            )
        (out / "rust/results.json").write_text(json.dumps(rust_rows, indent=2) + "\n")
        rust_summary = (
            {
                label: {
                    metric: stats([
                        next(c for c in x["configurations"] if c["label"] == label)[
                            metric
                        ]
                        for x in rust_rows
                        if not x["warmup"]
                    ])
                    for metric in (
                        "wall_ns",
                        "verified_sigabrt",
                        "final_file_count",
                        "final_file_bytes",
                        "observations",
                    )
                }
                for label in ("cum-diff", "per-diff", "cum-snap", "per-snap")
            }
            if args.rust_repeats
            else {}
        )
        (out / "rust/summary.json").write_text(
            json.dumps(rust_summary, indent=2) + "\n"
        )
        summarize(out)
        manifest["status"] = "pass"
    except BaseException as exc:
        manifest["status"] = "FAIL"
        manifest["error"] = repr(exc)
        raise
    finally:
        manifest["finished_utc"] = datetime.now(timezone.utc).isoformat()
        manifest["source_hashes_at_finish"] = source_hashes()
        save()


if __name__ == "__main__":
    main()
