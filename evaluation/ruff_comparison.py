"""Evaluate Ruff SIM115 and CloseFlow against the same labeled acquisition sites."""

from collections import defaultdict
import json
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory

from .benchmark import manual_suite, measure
from .cases import CASES

RUFF_VERSION = "0.12.0"


def ruff_diagnostics(directory):
    command = [sys.executable, "-m", "ruff"]
    version = subprocess.run([*command, "--version"], capture_output=True, text=True, check=False)
    if version.returncode or version.stdout.strip() != f"ruff {RUFF_VERSION}":
        raise RuntimeError(f"run with Ruff {RUFF_VERSION}: python -m pip install ruff=={RUFF_VERSION}")

    result = subprocess.run([*command, "check", "--isolated", "--no-cache", "--select", "SIM115",
                             "--target-version", "py312", "--output-format", "json",
                             str(directory)], capture_output=True, text=True, encoding="utf-8")
    if result.returncode not in {0, 1}:
        raise RuntimeError(result.stderr.strip() or f"Ruff exited with {result.returncode}")
    diagnostics = json.loads(result.stdout)
    if any(not isinstance(item.get("code"), str) or item["code"] != "SIM115" for item in diagnostics):
        raise RuntimeError("the Ruff input unexpectedly produced a non-SIM115 diagnostic")
    return diagnostics


def evaluate():
    with TemporaryDirectory(prefix="closeflow-labeled-") as root:
        directory = Path(root)
        for case in CASES:
            (directory / f"{case.name}.py").write_text(case.source, encoding="utf-8")
        diagnostics = ruff_diagnostics(directory)

    reported = defaultdict(set)
    labels = {case.name: case.labels for case in CASES}
    outside = []
    for item in diagnostics:
        case = Path(item["filename"]).stem
        line = item["location"]["row"]
        if line in labels[case]:
            reported[case].add(line)
        else:
            outside.append({"case": case, "line": line})

    manual = manual_suite()
    return {
        "ruff_version": RUFF_VERSION,
        "ruff_rule": "SIM115",
        "programs": manual["programs"],
        "labeled_sites": manual["sites"],
        "closeflow": manual["comparisons"]["full"],
        "ruff": measure((name, set(sites), {line for line, leak in sites.items() if leak},
                         reported[name]) for name, sites in labels.items()),
        "ruff_reports_outside_labeled_sites": sorted(outside, key=lambda row: (row["case"], row["line"])),
    }


def main():
    try:
        result = evaluate()
    except (OSError, RuntimeError, ValueError) as exc:
        print(str(exc), file=sys.stderr)
        return 2
    print(json.dumps(result, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
