import csv, hashlib, json, math


def read(p):
    return json.loads(p.read_text())


def writecsv(path, rows):
    if not rows:
        return
    with path.open("w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=sorted(set().union(*(r.keys() for r in rows))))
        w.writeheader()
        w.writerows(rows)


def supplement(out, with_validation=False):
    evidence = out.parent
    if with_validation:
        primary = evidence / "validation"
        assert read(primary / "summary.json")["status"] == "pass"
        paths = [
            p
            for directory in primary.iterdir()
            if directory.is_dir()
            for pattern in ["*_summary.json", "summary.json"]
            for p in directory.glob(pattern)
        ]
        paths += [
            evidence / "archive_binding/archive_binding_summary.json",
            evidence / "new_paths/revision_summary.json",
            evidence / "private_and_absent/private_summary.json",
            *[
                evidence / f"boundary_{n}_{k}_{f}/boundaries_summary.json"
                for n, k, f in [(5, 2, 1), (7, 4, 1), (9, 5, 2)]
            ],
            evidence / "trace_source8/trace_scaling.json",
        ]
        checks = []
        summaries = []
        for p in paths:
            value = read(p)
            assert value["status"] == "pass"
            relative = str(p.relative_to(evidence))
            named = value.get("checks", [dict(test=t) for t in value.get("tests", [])])
            if "reconstructions" in value:
                assert all(r["same_secret"] for r in value["reconstructions"])
            summaries.append(
                dict(
                    file=relative,
                    named_checks=len(named),
                    sha256=hashlib.sha256(p.read_bytes()).hexdigest(),
                )
            )
            for i, c in enumerate(named):
                checks.append(
                    dict(
                        file=relative,
                        index=i,
                        test=c.get("test", str(i)),
                        evidence=json.dumps(c, sort_keys=True),
                    )
                )
        writecsv(out / "validation_checks.csv", checks)
        fault_transactions = []
        for directory in primary.iterdir():
            receipt_path = directory / "receipts.json"
            if not directory.is_dir() or not receipt_path.exists():
                continue
            for entry in read(receipt_path):
                receipt = entry["receipt"]
                fault_transactions.append(
                    dict(
                        suite=directory.name,
                        label=entry["label"],
                        gas=receipt["gasUsed"],
                        status=receipt["status"],
                        blob_gas=receipt.get("blobGasUsed", 0),
                        calldata_bytes=entry["calldata_bytes"],
                        wall_ns=entry["wall_ns"],
                        hash=receipt["transactionHash"],
                    )
                )
        writecsv(out / "fault_transactions.csv", fault_transactions)

        writecsv(out / "validation_sources.csv", summaries)
        rows = []
        for label, file in [
            ("source8", evidence / "trace_source8/trace_scaling.json"),
            ("equal_source_target", evidence / "trace_equal/summary.json"),
        ]:
            result = read(file)
            assert result["status"] == "pass"
            for row in result["rows"]:
                rows.append(dict(sweep=label, **row))
        writecsv(out / "dispute_gas.csv", rows)
        optimized_path = evidence / "direct_baseline/summary.json"
        optimized = read(optimized_path)["rows"] if optimized_path.exists() else []
        if optimized:
            writecsv(out / "direct_token_baseline.csv", optimized)
    blobs = list(csv.DictReader((out / "blob_sizes.csv").open()))
    sizes = {
        float(r["mean_record_binary_bytes"]) for r in blobs if r["kind"] == "record"
    }
    assert len(sizes) == 1
    record_bytes = int(sizes.pop())
    capacity = (4095 * 31 - 8 - 13) // record_bytes
    capacityrows = []
    for n, f in [(4, 1), (7, 2), (13, 4)]:
        records = 991 * (n - f)
        count = math.ceil(records / capacity)
        capacityrows.append(
            dict(
                n=n,
                f=f,
                recipients=991,
                dealers_publishing=n - f,
                record_bytes=record_bytes,
                records_per_blob=capacity,
                records=records,
                record_only_blobs=count,
                blocks_at_paper_assumed_21_blobs=math.ceil(count / 21),
            )
        )
    writecsv(out / "capacity.csv", capacityrows)
    runs = list(csv.DictReader((out / "runs.csv").open()))
    rpc_rows = []
    role_values = list(csv.DictReader((out / "roles.csv").open()))
    for run in runs:
        rpc = read(out / run["run"] / "controller_rpc_metrics.json")
        rs = [r for r in role_values if r["run"] == run["run"]]
        rpc_rows.append(
            dict(
                run=run["run"],
                controller_json_request_bytes=rpc["request_body_bytes"],
                controller_json_response_bytes=rpc["response_body_bytes"],
                controller_rpc_calls=rpc["calls"],
                role_http_request_bytes=sum(int(r["rpc_tx_bytes"]) for r in rs),
                role_http_response_bytes=sum(int(r["rpc_rx_bytes"]) for r in rs),
                role_rpc_calls=sum(int(r["rpc_calls"]) for r in rs),
            )
        )
    writecsv(out / "rpc_traffic.csv", rpc_rows)
    phase_values = list(csv.DictReader((out / "phases.csv").open()))
    refreshes = []
    stage_names = [
        "generation",
        "reservation",
        "private-delivery",
        "public-record-publication",
        "commit-and-install",
    ]
    for run in runs:
        for epoch in [1, 2, 3]:
            selected = {
                r["phase"]: float(r["wall_ns"]) / 1e9
                for r in phase_values
                if r["run"] == run["run"]
                and r["epoch"] == str(epoch)
                and r["phase"] in stage_names
            }
            assert set(selected) == set(stage_names)
            refreshes.append(
                dict(
                    run=run["run"],
                    n=run["n"],
                    workload=run["workload"],
                    epoch=epoch,
                    measured_stage_sum_seconds=sum(selected.values()),
                    **{key + "_s": value for key, value in selected.items()},
                )
            )
    writecsv(out / "refresh_stages.csv", refreshes)
    lines = [
        "",
        "## Capacity calculation",
        "",
        f"Measured VESSBIN1 record size: {record_bytes} bytes; {capacity} records per record-only blob. "
        "A blob has 131072 bytes; the first field stores the root and each remaining field carries 31 payload bytes. "
        "Length and array/version prefixes use 8 and 13 bytes.",
        "",
        "`capacity.csv` estimates record-only capacity for 991 recipients and nD-fD publishing dealers. "
        "It excludes state commitment blobs and is not a measured 991-recipient recovery. "
        "The 21-blobs-per-block column uses the paper assumption, not a measured Cancun block limit.",
    ]
    if with_validation:
        lines += [
            "",
            "## Supplemental validation",
            "",
            f"{len(summaries)} evidence summaries passed; {len(checks)} named checks. "
            "Checks may contain multiple assertions and are not independent statistical repetitions.",
            "",
            "| File | Contents |",
            "|---|---|",
            "| `validation_sources.csv`, `validation_checks.csv` | Evidence paths, hashes and named check results |",
            "| `fault_transactions.csv` | Transaction receipts from fault tests |",
            "| `dispute_gas.csv` | Source-8 and equal-source/target dispute sweeps |",
        ]
        if optimized:
            lines.append(
                "| `direct_token_baseline.csv` | Direct certified token-row evaluation baseline |"
            )
        lines += [
            "",
            "Dispute sweeps are microbenchmarks. Total bisection gas includes initialization, "
            "endpoint responses, all midpoint transactions and the final decision. "
            "Fault-test costs are separate from normal lifecycle costs.",
        ]
    with (out / "REPORT.md").open("a") as f:
        f.write("\n".join(lines) + "\n")
