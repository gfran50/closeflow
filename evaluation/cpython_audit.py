"""Reproduce the tagged CPython audit and the two gzip fault injections."""

import argparse
import gzip
import hashlib
import io
import json
import sys
from pathlib import Path
from types import ModuleType, SimpleNamespace
from unittest.mock import patch
from urllib.request import urlopen

from closeflow import analyze

TAG = "v3.12.12"
BASE = f"https://raw.githubusercontent.com/python/cpython/{TAG}/Lib"
SHA256 = {
    "configparser.py": "8d822edd41d1085e0c697f1926f3f98e5c7889b4072361ae88726464b37f6460",
    "filecmp.py": "803d8494d5ae72f986f3dedaa30360fcc4467f9cb7b3106cf0d434d87a033d60",
    "fileinput.py": "b0cd2a3f01c96f594b6038e52bd83d489bfa081cc757103c70aab4e5b2c4fe1f",
    "gzip.py": "ea6e194b9df26398bf0d5215e63320c7b9d801b2d8b723fb9c80619df48076e9",
    "linecache.py": "9eb9194707991b49f9fea67a5222b0e6a0e49c865cdffc69fbc80a1f829e77fb",
    "netrc.py": "229da6d0cbe6a10295be6c64ac3806420ea018124c09e4887410548fc2fc8b5d",
    "plistlib.py": "502ea7953e190f0bb03c6acec41c6ab54eb51bbdbd9d8e1c41e53a2d2191aebf",
    "pstats.py": "476a7f4298d02d7445f65f464b1eeca3b1de7a74ce104e91f75c10a7eb1f9aee",
    "tokenize.py": "026f566ac63e60d69c8185a3880831b657accc5eac984fadf271fc99a5e5825d",
    "wave.py": "0330428ea9e45fee49acc4ae5bdca4c235f4236c51dab09f30442ccafa25c1f8",
}

# Positions are (line, 1-based UTF-8 byte column).
AUDIT = {
    "configparser.py": {(683, 22): "with"},
    "filecmp.py": {(77, 10): "with", (77, 33): "with"},
    "fileinput.py": {(338, 30): "object_owner", (343, 36): "object_owner",
                     (351, 36): "object_owner", (370, 34): "object_owner",
                     (407, 18): "confirmed_exception", (412, 16): "return_transfer"},
    "gzip.py": {(201, 44): "object_owner", (691, 21): "confirmed_exception",
                (698, 21): "confirmed_exception"},
    "linecache.py": {(141, 14): "with"},
    "netrc.py": {(74, 18): "with", (77, 18): "with"},
    "plistlib.py": {},
    "pstats.py": {(142, 18): "with", (197, 14): "with"},
    "tokenize.py": {(457, 14): "wrapper_owner"},
    "wave.py": {(282, 17): "object_owner", (443, 17): "object_owner"},
}


def verified_source(directory, name, fetch):
    p = directory / name
    if not p.exists() and fetch:
        with urlopen(f"{BASE}/{name}", timeout=15) as response:
            data = response.read()
        if hashlib.sha256(data).hexdigest() != SHA256[name]:
            raise ValueError(f"{name}: fetched bytes do not match the pinned SHA-256")
        p.write_bytes(data)
    data = p.read_bytes()
    if hashlib.sha256(data).hexdigest() != SHA256[name]:
        raise ValueError(f"{name}: local bytes do not match the pinned SHA-256")
    return data


def replay_gzip(data):
    """Execute the unchanged, verified stdlib implementation with in-memory streams."""
    if hashlib.sha256(data).hexdigest() != SHA256["gzip.py"]:
        raise ValueError("gzip.py byte integrity check failed")
    module = ModuleType("closeflow_cpython_gzip")
    exec(compile(data, "verified-cpython/gzip.py", "exec"), module.__dict__)
    rows = []
    for acquire_line, args in ((691, ["--decompress", "synthetic.gz"]), (698, ["synthetic"])):
        handle = io.BytesIO(b"example")

        def allocate(*_args, **_kwargs):
            return handle

        def fail_open(*_args, **_kwargs):
            raise OSError("injected while opening the wrapper")

        class FailsReading:
            def read(self, _):
                raise OSError("injected while reading")

        wrapper = (lambda *_: FailsReading()) if acquire_line == 691 else fail_open
        error = None
        try:
            with (patch.object(sys, "argv", ["gzip", *args]),
                  patch.object(module, "open", wrapper),
                  patch.object(module, "builtins", SimpleNamespace(open=allocate))):
                try:
                    module.main()
                except OSError as caught:
                    error = str(caught)
            rows.append({"acquisition_line": acquire_line, "injected_error": error,
                         "still_open_at_unwind": not handle.closed})
        finally:
            handle.close()
    return rows


def replay_fileinput(data):
    """Exercise the standard library hook with an invalid text encoding."""
    if hashlib.sha256(data).hexdigest() != SHA256["fileinput.py"]:
        raise ValueError("fileinput.py byte integrity check failed")
    module = ModuleType("closeflow_cpython_fileinput")
    exec(compile(data, "verified-cpython/fileinput.py", "exec"), module.__dict__)
    with io.BytesIO() as handle, patch.object(gzip, "open", return_value=handle):
        error = None
        try:
            module.hook_compressed("sample.gz", "r", encoding="closeflow-invalid-codec")
        except LookupError as caught:
            error = type(caught).__name__
        return {"acquisition_line": 407, "observed_error": error,
                "still_open_at_unwind": not handle.closed}


def evaluate(directory, fetch=False):
    if fetch:
        directory.mkdir(parents=True, exist_ok=True)
    report = {"source_tag": TAG, "files": {}, "gzip_replays": []}
    matches = True
    for name in SHA256:
        source = verified_source(directory, name, fetch)
        result = analyze(source, name)
        locations = {(site.line, site.column) for site in result.sites}
        findings = {(f.acquisition.line, f.acquisition.column) for f in result.findings}
        expected = {site for site, label in AUDIT[name].items() if label == "confirmed_exception"}
        matches &= locations == set(AUDIT[name]) and findings == expected and not result.truncated
        report["files"][name] = {
            "lines": len(source.splitlines()),
            "site_audit": [{"line": line, "column": col, "label": label}
                           for (line, col), label in AUDIT[name].items()],
            "detected_sites": sorted(locations),
            "findings": [{"line": f.acquisition.line, "column": f.acquisition.column,
                          "exit": f.exit_kind, "exit_line": f.exit_line}
                         for f in result.findings],
            "coverage": [{"line": c.line, "function": c.function, "reason": c.reason}
                         for c in result.coverage],
            "states": result.states,
            "truncated": result.truncated,
        }
        if name == "gzip.py":
            report["gzip_replays"] = replay_gzip(source)
        elif name == "fileinput.py":
            report["fileinput_replay"] = replay_fileinput(source)
    matches &= all(row["injected_error"] and row["still_open_at_unwind"]
                   for row in report["gzip_replays"])
    replay = report["fileinput_replay"]
    matches &= replay["observed_error"] == "LookupError" and replay["still_open_at_unwind"]
    return report, matches


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", type=Path, help="directory for the ten verified source files")
    parser.add_argument("--fetch", action="store_true", help="download any missing files")
    args = parser.parse_args()
    try:
        report, matches = evaluate(args.directory, args.fetch)
    except (OSError, ValueError) as exc:
        parser.exit(2, f"{exc}\n")
    print(json.dumps(report, indent=2))
    return int(not matches)


if __name__ == "__main__":
    raise SystemExit(main())
