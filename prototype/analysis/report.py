import argparse, csv, hashlib, json, math, statistics, sys, tarfile
from pathlib import Path
from collections import defaultdict

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "runner"))
from common import Native, save


def read(p):
    return json.loads(Path(p).read_text())


def csvout(p, rows):
    if not rows:
        return
    fields = sorted(set().union(*(r.keys() for r in rows)))
    with p.open("w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=fields)
        w.writeheader()
        w.writerows(rows)


def describe(xs):
    ys = sorted(xs)
    at = (len(ys) - 1) * 0.95
    lo = int(at)
    hi = math.ceil(at)
    return dict(
        samples=len(xs),
        mean=statistics.mean(xs),
        median=statistics.median(xs),
        min=min(xs),
        max=max(xs),
        stdev=statistics.stdev(xs) if len(xs) > 1 else None,
        p95=ys[lo] + (ys[hi] - ys[lo]) * (at - lo),
    )


def report(out, with_validation=False):
    plan = read(out / "plan.json")
    done = read(out / "summary.json")
    assert done["status"] == "pass" and done["runs"] == len(plan["cases"])
    hashes = read(out / "source_sha256.json")
    contract_build = read(out / "contract_build.json")
    deployments_verified = 0
    with tarfile.open(out / "source_snapshot.tar.gz") as tar:
        for path, h in hashes.items():
            assert hashlib.sha256(tar.extractfile(path).read()).hexdigest() == h
    runs = []
    phases = []
    txs = []
    roles = []
    calls = []
    recoveries = []
    blobs = []
    publications = []
    binaries = set()
    native = Native()
    try:
        for case in plan["cases"]:
            name = case["name"]
            path = out / name
            summary = read(path / "summary.json")
            assert summary["status"] == "pass"
            provenance = read(path / "provenance.json")
            binaries.add(provenance["binary_sha256"])
            assert (
                hashlib.sha256((path / "vess-prototype").read_bytes()).hexdigest()
                == provenance["binary_sha256"]
            )
            for source, h in provenance["sources"].items():
                assert hashes[source] == h, (name, source)
            param = summary["parameters"]
            assert (
                param["participants"],
                param["growth"],
                param["threshold"],
                param["epochs"],
            ) == (1024, 256, 128, 3)
            local = read(path / "phases.json")
            receipts = read(path / "receipts.json")
            metrics = read(path / "process_metrics.json")
            recon = read(path / "reconstructions.json")
            assert len(recon) == 4 and all(r["same_secret"] for r in recon)
            assert [r["threshold"] for r in recon] == [
                128,
                128,
                case["grown_threshold"],
                case["grown_threshold"],
            ]
            assert len(metrics) == 1280 + case["n"] + 3 and not any(
                "error" in r for r in metrics
            )
            assert len({r["pid"] for r in metrics}) == len(metrics)
            labels = {
                p["nonce"]: p["epoch"] for p in local if p["phase"] == "generation"
            }
            for p in local:
                flat = {k: v for k, v in p.items() if k != "peer_traffic"}
                flat.update({"peer_" + k: v for k, v in p["peer_traffic"].items()})
                flat.setdefault("epoch", labels.get(p.get("nonce"), "catch-up"))
                phases.append(
                    dict(
                        run=name,
                        n=case["n"],
                        workload=case["workload"],
                        repetition=case["repetition"],
                        **flat,
                    )
                )
            for r in receipts:
                rec = r["receipt"]
                assert rec["status"] == 1
                if r["label"].startswith("deploy:"):
                    compiled = contract_build[r["label"].split(":", 1)[1]]
                    creation = bytes.fromhex(
                        r["transaction"]["data"].removeprefix("0x")
                    )[: compiled["creation_code_bytes"]]
                    assert (
                        hashlib.sha256(creation).hexdigest()
                        == compiled["creation_code_sha256"]
                    )
                    deployments_verified += 1
                assert rec.get("blobGasUsed", 0) == r["blob_payload_bytes"]
                txs.append(
                    dict(
                        run=name,
                        n=case["n"],
                        workload=case["workload"],
                        label=r["label"],
                        gas=rec["gasUsed"],
                        blob_gas=rec.get("blobGasUsed", 0),
                        input_bytes=r["calldata_bytes"],
                        blob_bytes=r["blob_payload_bytes"],
                        wall_ns=r["wall_ns"],
                        hash=rec["transactionHash"],
                        block=rec["blockNumber"],
                    )
                )
            for role in metrics:
                peer = role["transport"]["outbound_peer"]
                transport = role["transport"]
                rpc = transport["ethereum_rpc"]
                roles.append(
                    dict(
                        run=name,
                        n=case["n"],
                        workload=case["workload"],
                        role=role["role"],
                        id=role["id"],
                        cpu_s=role["cpu_seconds"],
                        rss_kib=role["memory_kib"]["VmRSS"],
                        hwm_kib=role["memory_kib"]["VmHWM"],
                        durable_bytes=role["durable_bytes"],
                        inbound_tls_rx_bytes=transport["tls_rx_bytes"],
                        inbound_tls_tx_bytes=transport["tls_tx_bytes"],
                        outbound_peer_tls_rx_bytes=peer["tls_rx_bytes"],
                        outbound_peer_tls_tx_bytes=peer["tls_tx_bytes"],
                        peer_requests=peer["requests"],
                        rpc_rx_bytes=rpc["http_rx_bytes"],
                        rpc_tx_bytes=rpc["http_tx_bytes"],
                        rpc_calls=rpc["rpc_calls"],
                    )
                )
                assert all(c["ok"] for c in role["calls"])
                for i, c in enumerate(role["calls"]):
                    flat = {k: v for k, v in c.items() if k != "peer_traffic"}
                    flat.update({
                        "peer_" + k: v for k, v in c.get("peer_traffic", {}).items()
                    })
                    calls.append(
                        dict(
                            run=name,
                            role=role["role"],
                            id=role["id"],
                            sequence=i,
                            **flat,
                        )
                    )
            local_recovery = []
            for file in path.glob("recovery-*.json"):
                for r in read(file):
                    assert (
                        r["ready"]
                        and r["reads"] == case["k"]
                        and r["rejected"] == 0
                        and not r["localized"]
                    )
                    row = dict(run=name, n=case["n"], workload=case["workload"], **r)
                    recoveries.append(row)
                    local_recovery.append(row)
            assert len(local_recovery) == 2 * case["offline"]
            for file in sorted(path.glob("*blob-*.json")):
                obj = read(file)
                raw = bytes.fromhex(obj["blob"])
                packed = b"".join(raw[i + 1 : i + 32] for i in range(32, len(raw), 32))
                length = int.from_bytes(packed[:8], "big")
                body = packed[8 : 8 + length]
                kind = "state" if file.name.startswith("state-") else "record"
                count = 0
                mean = None
                if kind == "record":
                    records = native.call("decode_payload", bytes=body.hex())
                    count = len(records)
                    sizes = [
                        native.call("encode_payload", value=r)["length"] - 8
                        for r in records
                    ]
                    mean = statistics.mean(sizes)
                assert len(raw) == 131072 and length <= 4095 * 31 - 8
                blobs.append(
                    dict(
                        run=name,
                        n=case["n"],
                        workload=case["workload"],
                        file=file.name,
                        kind=kind,
                        records=count,
                        body_bytes=length,
                        blob_bytes=len(raw),
                        usable_utilization=length / (4095 * 31 - 8),
                        mean_record_binary_bytes=mean,
                    )
                )
            for p in [p for p in local if p["phase"] == "public-record-publication"]:
                state = read(path / f"state-publication-{p['nonce']}.json")
                assert state["blobs"] > 0
                publications.append(
                    dict(
                        run=name,
                        n=case["n"],
                        workload=case["workload"],
                        epoch=labels[p["nonce"]],
                        offline=p["count"],
                        signed_records=p["count"] * case["n"],
                        wall_s=p["wall_ns"] / 1e9,
                        execution_gas=p["gas"],
                        blob_gas=p["blob_gas"],
                        total_blobs=p["blob_gas"] // 131072,
                        state_blobs=state["blobs"],
                        state_payload_bytes=state["payload_bytes"],
                    )
                )
            catchup = next(p for p in local if p["phase"] == "catch-up")
            assert catchup["processed_epochs"] == 2
            assert [p["count"] for p in local if p["phase"] == "private-delivery"] == [
                1024 - case["offline"],
                1280 - case["offline"],
                1280,
            ]
            rows = [r for r in roles if r["run"] == name]
            runs.append(
                dict(
                    run=name,
                    n=case["n"],
                    k=case["k"],
                    f=case["f"],
                    workload=case["workload"],
                    repetition=case["repetition"],
                    lifecycle_s=summary["wall_ns"] / 1e9,
                    issuance_s=next(
                        p["wall_ns"] / 1e9
                        for p in local
                        if p["phase"] == "enrollment" and p["count"] == 1024
                    ),
                    enrollment_s=next(
                        p["wall_ns"] / 1e9
                        for p in local
                        if p["phase"] == "enrollment" and p["count"] == 256
                    ),
                    catchup_s=catchup["wall_ns"] / 1e9,
                    transactions=len(receipts),
                    execution_gas=sum(r["receipt"]["gasUsed"] for r in receipts),
                    blob_gas=sum(r["receipt"].get("blobGasUsed", 0) for r in receipts),
                    reconstructions=4,
                    verified_shares=sum(r["verified_shares"] for r in recon),
                    recovered_attempts=len(local_recovery),
                    phase_cpu_s=sum(
                        p["cpu_seconds"] for p in local if p["phase"] != "catch-up"
                    ),
                    unattributed_wall_s=(
                        summary["wall_ns"]
                        - sum(p["wall_ns"] for p in local if p["phase"] != "catch-up")
                    )
                    / 1e9,
                    max_phase_end_rss_gib=max(
                        p["aggregate_rss_kib_at_end"] for p in local
                    )
                    / 1048576,
                    role_durable_bytes=sum(r["durable_bytes"] for r in rows),
                    tls_edge_bytes=sum(
                        r["inbound_tls_rx_bytes"] + r["inbound_tls_tx_bytes"]
                        for r in rows
                    ),
                    peer_tls_bytes=sum(
                        r["outbound_peer_tls_rx_bytes"]
                        + r["outbound_peer_tls_tx_bytes"]
                        for r in rows
                    ),
                )
            )
    finally:
        native.close()
    assert len(binaries) == 1
    for name, rows in [
        ("runs", runs),
        ("phases", phases),
        ("transactions", txs),
        ("roles", roles),
        ("role_calls", calls),
        ("recovery", recoveries),
        ("blob_sizes", blobs),
        ("publication", publications),
    ]:
        csvout(out / (name + ".csv"), rows)
    groups = defaultdict(list)
    for r in runs:
        groups[r["n"], r["workload"]].append(r)
    stats = []
    for (n, w), rs in groups.items():
        for key, val in rs[0].items():
            if isinstance(val, (int, float)) and key not in (
                "n",
                "k",
                "f",
                "repetition",
            ):
                stats.append(
                    dict(n=n, workload=w, metric=key, **describe([r[key] for r in rs]))
                )
    csvout(out / "statistics.csv", stats)
    op = defaultdict(list)
    for c in calls:
        op[c["run"], c["role"], c["op"]].append(c["wall_ns"] / 1e6)
    csvout(
        out / "operation_latency_ms.csv",
        [
            dict(run=r, role=role, op=o, **describe(xs))
            for (r, role, o), xs in op.items()
        ],
    )
    tx_groups = defaultdict(list)
    for row in txs:
        tx_groups[row["n"], row["workload"], row["label"]].append(row)
    writecsv_rows = [
        dict(
            n=n,
            workload=w,
            label=label,
            metric=metric,
            **describe([r[metric] for r in rs]),
        )
        for (n, w, label), rs in tx_groups.items()
        for metric in ["gas", "blob_gas", "input_bytes", "wall_ns"]
    ]
    csvout(out / "transaction_operation_statistics.csv", writecsv_rows)
    role_groups = defaultdict(list)
    for row in roles:
        role_groups[row["run"], row["role"]].append(row)
    csvout(
        out / "role_totals.csv",
        [
            dict(
                run=run,
                role=role,
                processes=len(rs),
                **{
                    key: sum(r[key] for r in rs)
                    for key in [
                        "cpu_s",
                        "rss_kib",
                        "durable_bytes",
                        "inbound_tls_rx_bytes",
                        "inbound_tls_tx_bytes",
                        "outbound_peer_tls_rx_bytes",
                        "outbound_peer_tls_tx_bytes",
                        "peer_requests",
                        "rpc_rx_bytes",
                        "rpc_tx_bytes",
                        "rpc_calls",
                    ]
                },
            )
            for (run, role), rs in role_groups.items()
        ],
    )
    throughput = [
        dict(
            run=p["run"],
            epoch=p["epoch"],
            phase=p["phase"],
            count=p["count"],
            items_per_second=p["count"] * 1e9 / p["wall_ns"],
        )
        for p in phases
        if p.get("count", 0) > 0
        and p["phase"]
        in [
            "enrollment",
            "private-delivery",
            "archive-recovery",
            "reconstruction",
            "commit-and-install",
        ]
    ]
    csvout(out / "throughput.csv", throughput)
    audit = dict(
        status="pass",
        runs=len(runs),
        transactions=len(txs),
        contract_deployments_verified=deployments_verified,
        reconstructions=4 * len(runs),
        verified_shares=sum(r["verified_shares"] for r in runs),
        recovered_attempts=len(recoveries),
        all_fault_free_reads_exact_k=True,
        refresh_publications=len(publications),
        all_online_refreshes_with_state_blobs=sum(
            p["offline"] == 0 and p["state_blobs"] > 0 for p in publications
        ),
        binary_sha256=next(iter(binaries)),
        sources=len(hashes),
        analysis_sha256=hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
    )
    save(out / "audit.json", audit)
    lines = [
        "# End-to-end results",
        "",
        f"Status: {audit['status']}. {len(runs)} lifecycles, {len(txs):,} successful transactions, "
        f"{audit['reconstructions']} reconstructions, {audit['verified_shares']:,} verified shares, "
        f"and {len(recoveries)} recovered participant-attempt pairs.",
        "",
        f"{len(groups)} conditions, {plan['repetitions']} repetitions per condition. "
        "N=1024 to 1280; threshold 128 or 160 from epoch 2; epochs 0-3; "
        "1 or 16 offline participants; cumulative policy; difference records; delta=1. "
        "All fault-free recoveries read exactly kD admitted records.",
        "",
        "## Lifecycle measurements",
        "",
        "Medians across repetitions; raw values are in `runs.csv`.",
        "",
        "| nD | Workload | Lifecycle s | Issuance s | Enrollment s | Two-epoch catch-up s | Max phase-end RSS GiB |",
        "|---:|---|---:|---:|---:|---:|---:|",
    ]
    for (n, w), rs in sorted(groups.items()):
        lines.append(
            "| "
            + str(n)
            + " | "
            + w
            + " | "
            + " | ".join(
                f"{statistics.median(r[k] for r in rs):.3f}"
                for k in [
                    "lifecycle_s",
                    "issuance_s",
                    "enrollment_s",
                    "catchup_s",
                    "max_phase_end_rss_gib",
                ]
            )
            + " |"
        )
    lines += [
        "",
        "## Evidence files",
        "",
        "| File | Contents |",
        "|---|---|",
        "| `audit.json` | Source/binary hashes, deployment checks, reconstruction and recovery counts |",
        "| `runs.csv`, `statistics.csv` | Per-lifecycle measurements and statistics across repetitions |",
        "| `phases.csv`, `refresh_stages.csv` | Per-epoch measurements and refresh stage sums |",
        "| `publication.csv`, `blob_sizes.csv` | Signed records, state blobs, measured encoding sizes and publication gas |",
        "| `transactions.csv`, `transaction_operation_statistics.csv` | Receipts and gas/input/latency statistics by operation |",
        "| `recovery.csv` | Reads, localization and latency for each participant and missed attempt |",
        "| `roles.csv`, `role_calls.csv`, `role_totals.csv` | Process CPU, RSS, storage, calls and communication |",
        "| `operation_latency_ms.csv`, `throughput.csv`, `rpc_traffic.csv` | Request latency, phase throughput and RPC traffic |",
        "| `environment.json`, `source_snapshot.tar.gz`, `source_sha256.json` | Execution environment and measured sources |",
        "",
        "## Measurement definitions",
        "",
        "- One host, loopback mTLS and local Anvil with the block gas limit disabled. "
        "Generation deadlines use logical time advancement; WAN latency and public-chain finality are excluded.",
        "- Online shares use direct TLS. Offline recovery verifies signed, encrypted public records. "
        "Every refresh publishes state commitments, including refreshes with no public recipients.",
        "- Refresh totals sum five measured stages; inter-stage overhead is included only in lifecycle wall time. "
        "Catch-up includes both archive-recovery phases and is excluded from phase sums to avoid double counting.",
        "- Each recovery row covers one missed attempt. Record latency excludes state retrieval and installation; "
        "`complete_with_state_and_install_ns` includes both.",
        "- TLS bytes sum server-side receive/send counters once per connection, including TLS framing but excluding TCP/IP headers. "
        "Outbound peer counters overlap with these totals. Controller JSON bytes and role HTTP bytes have different framing.",
        "- Phase CPU includes role processes, coordinator, Anvil and native utilities. RSS is sampled at phase end, "
        "not continuously. Unattributed wall time covers work outside measured phases; durable bytes are final stored size.",
        "- Request and recovery samples within a lifecycle are not independent experiment repetitions.",
    ]
    (out / "REPORT.md").write_text("\n".join(lines) + "\n")
    from supplement import supplement

    supplement(out, with_validation=with_validation)
    print(json.dumps(audit, indent=2))


if __name__ == "__main__":
    p = argparse.ArgumentParser()
    p.add_argument("out", type=Path)
    p.add_argument("--with-validation", action="store_true")
    a = p.parse_args()
    report(a.out, a.with_validation)
