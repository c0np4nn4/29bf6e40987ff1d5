import argparse
import json
import os
from pathlib import Path
import subprocess
import sys
import time

ROOT = Path(__file__).resolve().parent
PROTO = ROOT / "prototype"
CHECKS = (
    "examples",
    "constructive",
    "pastshares",
    "exposure",
    "ledger",
    "recovery",
    "schedule",
    "integration",
)
GROUPS = ("quick", "verify", "model", "build", "validate", "matrix", "report", "all")
SUITES = {
    "crypto": ["test_cross_crypto.py"],
    "qualification": ["test_protocol.py", "qualification"],
    "cumulative": ["test_protocol.py", "cumulative"],
    "per-attempt": ["test_protocol.py", "per-attempt"],
    "disputes": ["test_disputes.py"],
    "recovery-faults": ["test_recovery.py"],
    "canceling-recovery": ["test_recovery.py", "--cancel"],
    "staging": ["test_staging.py"],
}


def task_list(mode, out):
    py = [sys.executable, "-B", "-u"]
    p = out / "prototype"
    if mode in CHECKS:
        return [(mode, py + [str(ROOT / "specification/run_all.py"), mode])]
    model = [
        (
            "verification",
            py
            + [
                str(ROOT / "specification/verify.py"),
                "--out",
                str(out / "verification"),
            ],
        ),
        (
            "model_benchmark",
            py
            + [
                str(ROOT / "specification/model_benchmark.py"),
                "--suite",
                "all",
                "--repeats",
                "10",
                "--warmups",
                "1",
                "--rust-repeats",
                "20",
                "--out",
                str(out / "model_benchmark"),
            ],
        ),
        (
            "model_audit",
            py
            + [str(ROOT / "specification/audit_e2e.py"), str(out / "model_benchmark")],
        ),
        (
            "model_report",
            py
            + [
                str(ROOT / "specification/analysis/report.py"),
                str(out / "model_benchmark"),
            ],
        ),
    ]
    build = [
        (
            "rust_build",
            [
                "cargo",
                "build",
                "--locked",
                "--offline",
                "--release",
                "--manifest-path",
                str(PROTO / "rust/Cargo.toml"),
            ],
        ),
        (
            "rust_units",
            [
                "cargo",
                "test",
                "--locked",
                "--offline",
                "--manifest-path",
                str(PROTO / "rust/Cargo.toml"),
            ],
        ),
        (
            "contracts_build",
            ["forge", "build", "--offline", "--root", str(PROTO / "contracts")],
        ),
        (
            "baseline_build",
            [
                "forge",
                "build",
                "--offline",
                "--root",
                str(PROTO / "analysis/direct_baseline"),
            ],
        ),
    ]
    validation = [
        (
            "validation",
            py + [str(PROTO / "runner/validate.py"), "--out", str(p / "validation")],
        ),
        (
            "archive_binding",
            py
            + [
                str(PROTO / "runner/test_archive_binding.py"),
                "--out",
                str(p / "archive_binding"),
            ],
        ),
        (
            "new_paths",
            py
            + [str(PROTO / "runner/test_revision.py"), "--out", str(p / "new_paths")],
        ),
    ]
    for name, module in [
        ("private_and_absent", "test_private_and_absent"),
        ("trace_source8", "test_dispute_scaling"),
    ]:
        validation.append((
            name,
            py + [str(PROTO / "runner" / (module + ".py")), "--out", str(p / name)],
        ))
    for n, k, f in [(5, 2, 1), (7, 4, 1), (9, 5, 2)]:
        name = f"boundary_{n}_{k}_{f}"
        validation.append((
            name,
            py
            + [
                str(PROTO / "runner/test_boundaries.py"),
                "--n",
                str(n),
                "--k",
                str(k),
                "--f",
                str(f),
                "--out",
                str(p / name),
            ],
        ))
    validation += [
        (
            "trace_equal",
            py
            + [
                str(PROTO / "analysis/trace_constant_sources.py"),
                "--out",
                str(p / "trace_equal"),
            ],
        ),
        (
            "direct_baseline",
            py
            + [
                str(PROTO / "analysis/direct_token_baseline.py"),
                "--out",
                str(p / "direct_baseline"),
            ],
        ),
    ]
    matrix = [
        (
            "matrix",
            py
            + [
                str(PROTO / "runner/matrix.py"),
                "--repetitions",
                "1",
                "--out",
                str(p / "matrix"),
            ],
        )
    ]
    report = [
        (
            "prototype_report",
            py + [str(PROTO / "analysis/report.py"), str(p / "matrix")],
        )
    ]
    if mode == "quick":
        return [("verification", model[0][1] + ["--quick"])]
    groups = {
        "verify": model[:1],
        "model": model[1:],
        "build": build,
        "validate": validation,
        "matrix": matrix,
        "report": report,
        "all": build
        + model
        + validation
        + matrix
        + [(report[0][0], report[0][1] + ["--with-validation"])],
    }
    if mode in groups:
        return groups[mode]
    items = {
        name.replace("_", "-"): [(name, command)]
        for name, command in build + model + validation
    }
    for name, options in SUITES.items():
        items[name] = [
            (
                name,
                py
                + [
                    str(PROTO / "runner" / options[0]),
                    *options[1:],
                    "--out",
                    str(p / name),
                ],
            )
        ]
    items["e2e"] = [
        ("e2e", py + [str(PROTO / "runner/e2e.py"), "--out", str(p / "e2e")])
    ]
    return items[mode]


def command_names():
    individual = [
        name.replace("_", "-")
        for name, _ in task_list("all", ROOT / "results/full")
        if name not in {"matrix", "prototype_report"}
    ]
    return list(dict.fromkeys([*CHECKS, *GROUPS, *SUITES, "e2e", *individual]))


def main():
    parser = argparse.ArgumentParser(description="Build, verify and benchmark VESS.")
    parser.add_argument("command", choices=command_names())
    parser.add_argument("--out", type=Path)
    parser.add_argument(
        "--resume",
        action="store_true",
        help="Skip completed tasks in this campaign; preserve failed logs.",
    )
    args, options = parser.parse_known_args()
    if not __debug__:
        parser.error("Assertions are part of the verification; do not use python -O.")
    out = (
        args.out
        or ROOT / "results" / ("full" if args.command == "all" else args.command)
    ).resolve()
    tasks = task_list(args.command, out)
    if options:
        if (
            len(tasks) != 1
            or args.command in CHECKS
            or args.command in {"verification", "model-audit", "model-report"}
        ):
            parser.error(
                "Extra options are supported only for a single experiment with its own argument parser."
            )
        tasks = [(tasks[0][0], tasks[0][1] + options)]
    out.mkdir(parents=True, exist_ok=True)
    (out / "logs").mkdir(exist_ok=True)
    (out / "prototype").mkdir(exist_ok=True)
    manifest = out / ("campaign_" + args.command + ".json")
    if manifest.exists() and not args.resume:
        parser.error(f"{manifest} already exists; use a new --out or explicit --resume")
    state = (
        json.loads(manifest.read_text())
        if manifest.exists()
        else dict(
            status="running",
            command=args.command,
            tasks=[],
            python=sys.version,
            started=time.time(),
        )
    )
    completed = {t["task"] for t in state["tasks"] if t["returncode"] == 0}
    previous = {t["task"]: t["command"] for t in state["tasks"] if t["returncode"] == 0}
    if any(name in previous and previous[name] != command for name, command in tasks):
        parser.error(
            "Completed tasks used different options; choose a new --out directory."
        )
    env = dict(os.environ, PYTHONDONTWRITEBYTECODE="1", MPLBACKEND="Agg")
    env.pop("PYTHONOPTIMIZE", None)

    def save():
        manifest.write_text(json.dumps(state, indent=2) + "\n")

    state["status"] = "running"
    save()
    for name, command in tasks:
        if name in completed:
            print("SKIP completed " + name, flush=True)
            continue
        log = out / "logs" / (name + ".log")
        if log.exists():
            log.rename(log.with_suffix(".previous-" + str(time.time_ns()) + ".log"))
        print("START " + name, flush=True)
        state["active"] = name
        save()
        started = time.monotonic()
        with log.open("w") as stream:
            with subprocess.Popen(
                command,
                cwd=PROTO / "runner",
                env=env,
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                text=True,
                bufsize=1,
            ) as process:
                for line in process.stdout:
                    stream.write(line)
                    stream.flush()
                    print(line, end="", flush=True)
                returncode = process.wait()
        row = dict(
            task=name,
            returncode=returncode,
            seconds=time.monotonic() - started,
            command=command,
            log=str(log.relative_to(out)),
        )
        state["tasks"].append(row)
        save()
        print("END " + json.dumps(row), flush=True)
        if returncode:
            state["status"] = "FAIL"
            save()
            return returncode
    state.update(status="pass", active=None, finished=time.time())
    save()
    print("PASS " + str(manifest), flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
