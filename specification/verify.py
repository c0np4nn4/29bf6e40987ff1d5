import argparse
import json
import os
from pathlib import Path
import re
import subprocess
import sys

ROOT = Path(__file__).resolve().parent


def normalized(text):
    return [
        line for line in text.splitlines() if not re.fullmatch(r"\s*\[\d+ s\]", line)
    ]


def main():
    parser = argparse.ArgumentParser(
        description="Run model regressions and cross-language checks."
    )
    group = parser.add_mutually_exclusive_group()
    group.add_argument("--quick", action="store_true")
    group.add_argument("--update-expected", action="store_true")
    parser.add_argument(
        "--out", type=Path, default=ROOT.parent / "results/verification"
    )
    args = parser.parse_args()
    if not __debug__:
        parser.error("Python assertions must be enabled")
    if os.name == "posix":
        import resource

        resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    results = args.out.resolve()
    results.mkdir(parents=True, exist_ok=True)
    manifest = {
        "mode": "quick" if args.quick else "full",
        "python": sys.version,
        "checks": {},
        "status": "running",
    }
    summary = results / "verification.json"

    def save():
        summary.write_text(json.dumps(manifest, indent=2) + "\n")

    def run(name, command, stdout_only=False):
        print("Running " + name, flush=True)
        path = results / (name + ".txt")
        with path.open("w") as stream:
            result = subprocess.run(
                command,
                cwd=ROOT,
                stdout=stream,
                stderr=None if stdout_only else subprocess.STDOUT,
            )
        manifest["checks"][name] = {"exit_code": result.returncode, "output": path.name}
        save()
        if result.returncode:
            raise RuntimeError(f"{name} failed: see {path}")
        return path.read_text()

    save()
    try:
        run(
            "python_regressions",
            [sys.executable, "-B", "-m", "unittest", "discover", "-s", "tests", "-v"],
        )
        run(
            "rust_regressions",
            [
                "cargo",
                "test",
                "--offline",
                "--manifest-path",
                str(ROOT.parent / "ledger-check/Cargo.toml"),
            ],
        )
        run(
            "rust_build",
            [
                "cargo",
                "build",
                "--offline",
                "--release",
                "--manifest-path",
                str(ROOT.parent / "ledger-check/Cargo.toml"),
            ],
        )
        py = run(
            "schedule_python",
            [sys.executable, "-B", "run_all.py", "schedule"],
            stdout_only=True,
        )
        rust = run(
            "schedule_rust",
            [str(ROOT.parent / "ledger-check/target/release/ledger-rs"), "schedule"],
            stdout_only=True,
        )
        if py != rust or len(py.splitlines()) != 72:
            raise RuntimeError(
                "Python/Rust schedules differ or do not have 72 observations"
            )
        manifest["schedule_match"] = True
        if not args.quick:
            full = run("python_full", [sys.executable, "-B", "run_all.py", "all"])
            expected = ROOT / "expected_output.txt"
            if args.update_expected:
                expected.write_text(full)
                manifest["expected_output"] = "updated after successful checks"
            else:
                if normalized(full) != normalized(expected.read_text()):
                    raise RuntimeError(
                        "Full output differs from expected_output.txt (timing lines excluded)"
                    )
                manifest["expected_output"] = "matched"
        manifest["status"] = "pass"
        save()
    except (OSError, RuntimeError) as exc:
        manifest["status"] = "FAIL"
        manifest["error"] = str(exc)
        save()
        print(str(exc), file=sys.stderr)
        return 1
    print("Verification passed; outputs: " + str(results), flush=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
