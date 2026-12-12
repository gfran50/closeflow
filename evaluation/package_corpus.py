"""Scan a hash-pinned set of Python packages from PyPI."""

import argparse
import json
import platform
from dataclasses import asdict, dataclass
from hashlib import sha256
from io import BytesIO
from pathlib import Path, PurePosixPath
from statistics import median
from time import perf_counter
from urllib.request import urlopen
from zipfile import ZipFile

from closeflow import analyze
from evaluation.package_labels import (
    audit_discovery, check_replays, compare_labels, opening_calls, replay_click, replay_terminal,
)


@dataclass(frozen=True)
class Package:
    name: str
    version: str
    package_dir: str
    wheel: str
    digest: str
    distribution_path: str


PACKAGES = (
    Package("build", "1.3.0", "build", "build-1.3.0-py3-none-any.whl",
            "7145f0b5061ba90a1500d60bd1b13ca0a8a4cebdd0cc16ed8adf1c0e739f43b4",
            "cb/8c/2b30c12155ad8de0cf641d76a8b396a16d2c36bc6d50b621a62b7c4567c1"),
    Package("click", "8.2.1", "click", "click-8.2.1-py3-none-any.whl",
            "61a3265b914e850b85317d0b3109c7f8cd35a670f963866005d6ef1d5175a12b",
            "85/32/10bb5764d90a8eee674e9dc6f4db6a0ab47c8c4d0d83c27f7c39ac415a4d"),
    Package("filelock", "3.18.0", "filelock", "filelock-3.18.0-py3-none-any.whl",
            "c401f4f8377c4464e6db25fff06205fd89bdd83b65eb0488ed1b160f780e21de",
            "4d/36/2a115987e2d8c300a974597416d9de88f2444426de9571f4b59b2cca3acc"),
    Package("joblib", "1.5.1", "joblib", "joblib-1.5.1-py3-none-any.whl",
            "4719a31f054c7d766948dcd83e9613686b27114f190f717cec7eaa2084f8a74a",
            "7d/4f/1195bbac8e0c2acc5f740661631d8d750dc38d4a32b23ee5df3cde6f4e0d"),
    Package("python-dotenv", "1.1.1", "dotenv", "python_dotenv-1.1.1-py3-none-any.whl",
            "31f23644fe2602f88ff55e1f5c79ba497e01224ee7737937930c448e4d0e24dc",
            "5f/ed/539768cf28c661b5b068d66d96a2f155c4971a5d55684a514c1a0e0dec2f"),
    Package("requests", "2.32.5", "requests", "requests-2.32.5-py3-none-any.whl",
            "2462f94637a34fd532264295e186976db0f5d453d1cdd31473c85a6a161affb6",
            "1e/db/4254e3eabe8020b458f1a747140d32277ec7a271daf1d235b70dc0b4e6e3"),
    Package("tinydb", "4.8.2", "tinydb", "tinydb-4.8.2-py3-none-any.whl",
            "f97030ee5cbc91eeadd1d7af07ab0e48ceb04aa63d4a983adbaca4cba16e86c3",
            "78/17/853354204e1ca022d6b7d011ca7f3206c4f8faa3cc743e92609b49c1d83f"),
    Package("toml", "0.10.2", "toml", "toml-0.10.2-py2.py3-none-any.whl",
            "806143ae5bfb6a3c6e736a764057db0e6a0e05e338b5630894a5f779cabb4f9b",
            "44/6f/7120676b6d73228c96e17f1f794d8ab046fc910d781c8d151120c3f1569e"),
)
EXCLUDED = {"tests", "test", "testing", "externals", "_vendor", "_vendored"}
COUNTS = ("files", "physical_lines", "files_with_analysis", "detected_sites",
          "sites_with_findings", "findings", "coverage_notes", "truncated_files", "state_steps")


def read_wheel(package, directory, fetch):
    path = directory / package.wheel
    download = fetch and not path.exists()
    if download:
        url = f"https://files.pythonhosted.org/packages/{package.distribution_path}/{package.wheel}"
        with urlopen(url, timeout=20) as response:
            data = response.read()
    else:
        data = path.read_bytes()
    if sha256(data).hexdigest() != package.digest:
        raise ValueError(f"{package.wheel}: wheel bytes do not match the pinned SHA-256")
    if download:
        path.write_bytes(data)
    return data


def package_sources(package, directory, fetch):
    with ZipFile(BytesIO(read_wheel(package, directory, fetch))) as wheel:
        files = []
        for name in sorted(wheel.namelist()):
            path = PurePosixPath(name)
            if (path.parts[0] == package.package_dir and path.suffix == ".py"
                    and not EXCLUDED.intersection(path.parts[:-1])
                    and not path.stem.startswith("test_") and path.stem not in {"conftest", "testing"}):
                files.append((name, wheel.read(name)))
        if not files:
            raise ValueError(f"{package.wheel}: no matching Python sources")
        return files


def scan_sources(sources):
    result = dict.fromkeys(COUNTS, 0)
    result["files"] = len(sources)
    result["physical_lines"] = sum(len(contents.splitlines()) for _, contents in sources)
    diagnostics = []
    sites = []
    for name, contents in sources:
        scan = analyze(contents, filename=name)
        result["files_with_analysis"] += int(scan.states > 0)
        result["state_steps"] += scan.states
        result["detected_sites"] += len(scan.sites)
        flagged = {finding.acquisition for finding in scan.findings}
        result["sites_with_findings"] += len(flagged)
        sites.extend({"file": name, **asdict(site), "has_finding": site in flagged}
                     for site in scan.sites)
        result["findings"] += len(scan.findings)
        result["coverage_notes"] += len(scan.coverage)
        result["truncated_files"] += int(scan.truncated)
        if scan.findings or scan.coverage:
            diagnostics.append({
                "file": name,
                "findings": [asdict(finding) for finding in scan.findings],
                "coverage": [asdict(note) for note in scan.coverage],
                "truncated": scan.truncated,
            })
    return {**result, "sites": sites, "diagnostics": diagnostics}


def evaluate(directory, fetch=False, timings=False):
    if fetch:
        directory.mkdir(parents=True, exist_ok=True)
    work = [(p, package_sources(p, directory, fetch)) for p in PACKAGES]
    calls = opening_calls(source for _, sources in work for source in sources)
    packages = [{"package": p.name, "version": p.version, "wheel_sha256": p.digest,
                 **scan_sources(sources)} for p, sources in work]
    click_sources = dict(next(sources for p, sources in work if p.name == "click"))
    labels = compare_labels(packages)
    records = replay_click(click_sources["click/_compat.py"])
    records.extend(replay_terminal(click_sources["click/_termui_impl.py"]))
    check_replays(packages, records)
    report = {"packages": packages,
              "call_census": audit_discovery(calls, labels),
              "ownership_labels": labels,
              "exception_replay": records,
              "totals": {key: sum(package[key] for package in packages) for key in COUNTS}}
    if timings:
        samples = []
        for _ in range(5):
            start = perf_counter()
            for _, sources in work:
                scan_sources(sources)
            samples.append(round((perf_counter() - start) * 1000, 2))
        report["median_scan_ms"] = median(samples)
        report["timing"] = {"samples_ms": samples, "platform": platform.system(),
                            "python": platform.python_version()}
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", type=Path, help="directory for the pinned PyPI wheels")
    parser.add_argument("--fetch", action="store_true", help="download wheels missing from the directory")
    parser.add_argument("--timings", action="store_true", help="include median time for five scans")
    args = parser.parse_args()
    try:
        report = evaluate(args.directory, args.fetch, args.timings)
    except (OSError, SyntaxError, ValueError, RecursionError) as exc:
        parser.exit(2, f"{exc}\n")
    print(json.dumps(report, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
