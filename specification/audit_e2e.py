import json
from pathlib import Path
import statistics
import sys
from model_benchmark import source_hashes


def audit(directory):
    root = Path(directory)
    manifest = json.loads((root / "manifest.json").read_text())
    assert manifest["status"] == "pass"
    assert (
        manifest["source_hashes"]
        == manifest["source_hashes_at_finish"]
        == source_hashes()
    ), "source changed"
    summary = json.loads((root / "summary.json").read_text())
    results = [
        json.loads(p.read_text()) for p in sorted((root / "trials").glob("*.json"))
    ]
    assert len(results) == manifest["completed_trials"]
    groups = {}
    totals = dict(
        trials=0,
        warmups=0,
        reconstructions=0,
        exact_share_checks=0,
        recovery_successes=0,
        expected_unavailability_failures=0,
        verified_sigabrt=0,
    )
    for x in results:
        assert x["status"] == "pass" and x["resources"]["exit_code"] == 0
        c = x["config"]
        if c["warmup"]:
            totals["warmups"] += 1
            continue
        totals["trials"] += 1
        groups.setdefault(c["label"], []).append(x)
        recovery = [e for e in x["events"] if e["kind"] == "recovery_result"]
        successes = [e for e in recovery if e["success"]]
        failures = [e for e in recovery if not e["success"]]
        counts = x["counters"]
        assert len(successes) == counts["recovery_successes"]
        assert len(failures) == counts.get("expected_unavailability_failures", 0)
        assert (
            sum(e["reads"] for e in recovery)
            == counts["recovery_reads"]
            == counts["archive_records_decrypted"]
        )
        assert all(e["reads"] <= e["bound"] for e in successes)
        assert all(e["unavailable"] > e["tolerance"] for e in failures)
        assert counts["secret_reconstructions"] == 3
        assert counts["exact_share_checks"] == sum(c["N"][1:])
        expected = c["offline"] * (
            1 if c["fmt"] == "snap" or c["scenario"] == "mixed" else 2
        )
        assert len(successes) == expected
        if c["scenario"] == "normal":
            assert all(
                e["reads"] == c["committee"][1] and e["phase"] == "aggregate"
                for e in successes
            )
        for key, field in [
            ("reconstructions", "secret_reconstructions"),
            ("exact_share_checks", "exact_share_checks"),
            ("recovery_successes", "recovery_successes"),
            ("expected_unavailability_failures", "expected_unavailability_failures"),
        ]:
            totals[key] += counts.get(field, 0)
        assert len([e for e in x["events"] if e["kind"] == "attempt_committed"]) == 3
        assert len([e for e in x["events"] if e["kind"] == "disputes"]) == 1
    assert set(groups) == set(summary)
    for label, xs in groups.items():
        s = summary[label]
        assert s["trials"] == len(xs)
        for key in ("total_wall_ns", "total_cpu_ns"):
            actual = [x[key] for x in xs]
            assert statistics.median(actual) == s["metrics"][key]["median"]
            assert statistics.mean(actual) == s["metrics"][key]["mean"]
    rust = json.loads((root / "rust/results.json").read_text())
    for x in rust:
        assert x["resources"]["exit_code"] == 0
        assert sum(c["observations"] for c in x["configurations"]) == 72
        assert sum(c["verified_sigabrt"] for c in x["configurations"]) == 30
        if not x["warmup"]:
            totals["verified_sigabrt"] += 30
    totals["conditions"] = len(groups)
    totals["rust_measured_schedules"] = sum(not x["warmup"] for x in rust)
    totals["status"] = "pass"
    (root / "audit.json").write_text(json.dumps(totals, indent=2) + "\n")
    print(json.dumps(totals, indent=2))


if __name__ == "__main__":
    audit(sys.argv[1])
