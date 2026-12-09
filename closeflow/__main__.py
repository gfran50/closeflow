"""Command-line entry point."""

import argparse
import json
import sys
from dataclasses import asdict
from pathlib import Path

from . import Options, analyze

IGNORED = {
    ".git",
    ".venv",
    "venv",
    "__pycache__",
    "build",
    "dist",
    "node_modules",
    ".tox",
    ".nox",
    ".mypy_cache",
    ".pytest_cache",
}


def input_files(paths):
    files = set()
    errors = []
    for name in paths:
        root = Path(name)
        if root.is_file() and root.suffix == ".py":
            files.add(root.resolve())
        elif root.is_dir():
            for parent, dirs, names in root.walk(on_error=lambda exc: errors.append(str(exc))):
                dirs[:] = sorted(d for d in dirs if d not in IGNORED and not d.startswith("."))
                for entry in names:
                    path = parent / entry
                    if path.suffix == ".py" and not path.is_symlink() and path.is_file():
                        files.add(path.resolve())
        else:
            errors.append(f"{name}: expected a Python file or directory")
    if not files and not errors:
        errors.append("no Python source files found")
    return sorted(files), errors


def display_path(path):
    cwd = Path.cwd()
    return (path.relative_to(cwd) if path.is_relative_to(cwd) else path).as_posix()


def positive_int(raw):
    value = int(raw)
    if value < 1:
        raise argparse.ArgumentTypeError("expected a positive integer")
    return value


def text_output(rows, errors, show_coverage):
    for path, result in rows:
        for finding in result.findings:
            site = finding.acquisition
            print(
                f"{path}:{site.line}:{site.column}: CF001 "
                f"{finding.owner} may leave a handle open on {finding.exit_kind} "
                f"(exit line {finding.exit_line})"
            )
            for event in finding.trace:
                print(
                    f"  L{event.line}: {event.description}"
                    if event.line
                    else f"  {event.description}"
                )
        if show_coverage or result.truncated:
            for item in result.coverage:
                print(f"{path}:{item.line}: CF000 {item.function}: {item.reason}")
    for error in errors:
        print(error, file=sys.stderr)
    print(
        f"Scanned {len(rows)} file(s), "
        f"{sum(len(r.sites) for _, r in rows)} acquisition site(s), "
        f"{sum(len(r.findings) for _, r in rows)} finding(s), "
        f"{sum(len(r.coverage) for _, r in rows)} coverage note(s)."
    )


def main(argv=None):
    parser = argparse.ArgumentParser(
        prog="closeflow",
        description="Find locally owned Python I/O handles left open at function exits.",
    )
    parser.add_argument("paths", nargs="+", help="Python files or directories")
    parser.add_argument("--format", choices=("text", "json"), default="text")
    parser.add_argument("--check", action="store_true", help="exit 1 when findings are present")
    parser.add_argument(
        "--show-coverage", action="store_true", help="show scope gaps in text output"
    )
    parser.add_argument(
        "--strict-coverage", action="store_true", help="exit 2 for any coverage gap"
    )
    parser.add_argument(
        "--annotated-guards-only",
        action="store_true",
        help="correlate parameter truth tests only for annotated bools",
    )
    parser.add_argument(
        "--state-limit",
        type=positive_int,
        default=Options().state_limit,
        help="maximum abstract evaluation steps per file",
    )
    parser.add_argument(
        "--summary-limit",
        type=positive_int,
        default=Options().summary_limit,
        help="maximum abstract evaluation steps per call summary",
    )
    parser.add_argument(
        "--no-implicit-exceptions",
        action="store_true",
        help="ablation: omit modeled implicit exceptions",
    )
    parser.add_argument(
        "--no-helpers", action="store_true", help="ablation: use opaque call transfer for helpers"
    )
    parser.add_argument(
        "--no-guards", action="store_true", help="ablation: forget correlated Boolean facts"
    )
    args = parser.parse_args(argv)
    options = Options(
        implicit_exceptions=not args.no_implicit_exceptions,
        helper_summaries=not args.no_helpers,
        correlate_guards=not args.no_guards,
        state_limit=args.state_limit,
        infer_guards=not args.annotated_guards_only,
        summary_limit=args.summary_limit,
    )
    files, errors = input_files(args.paths)
    rows = []
    for path in files:
        display = display_path(path)
        try:
            rows.append((display, analyze(path.read_bytes(), display, options)))
        except (OSError, SyntaxError, ValueError, RecursionError) as exc:
            errors.append(f"{display}: {exc}")
    errors.sort()

    if args.format == "json":
        print(
            json.dumps(
                {
                    "schema_version": 1,
                    "files": [{"path": path, **asdict(result)} for path, result in rows],
                    "errors": errors,
                },
                indent=2,
                ensure_ascii=True,
            )
        )
    else:
        text_output(rows, errors, args.show_coverage or args.strict_coverage)
    if errors or any(r.truncated or (args.strict_coverage and r.coverage) for _, r in rows):
        return 2
    return int(args.check and any(r.findings for _, r in rows))


if __name__ == "__main__":
    raise SystemExit(main())
