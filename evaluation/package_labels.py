"""Ownership labels for the acquisition sites inspected in the pinned wheels."""

import __future__
import ast
import contextlib
import os
from io import BytesIO, StringIO
from traceback import extract_stack, extract_tb
from types import SimpleNamespace

# Coordinates are one-based and refer to wheel sources. Object fields are
# classified separately because their lifetime extends beyond local analysis.
LABELS = (
    ("build/_builder.py", 62, 14, "context_manager"),
    ("click/_compat.py", 366, 16, "injected_exception"),
    ("click/_compat.py", 368, 12, "injected_exception"),
    ("click/_termui_impl.py", 635, 18, "context_manager"),
    ("click/_termui_impl.py", 652, 18, "context_manager"),
    ("click/_termui_impl.py", 681, 16, "finally_close"),
    ("click/_termui_impl.py", 810, 17, "injected_exception"),
    ("click/utils.py", 139, 17, "explicit_close"),
    ("dotenv/cli.py", 62, 14, "context_manager"),
    ("dotenv/main.py", 55, 18, "context_manager"),
    ("dotenv/main.py", 140, 18, "context_manager"),
    ("joblib/_store_backends.py", 470, 14, "context_manager"),
    ("joblib/compressor.py", 289, 24, "object_field"),
    ("joblib/func_inspect.py", 63, 14, "context_manager"),
    ("joblib/logger.py", 125, 22, "context_manager"),
    ("joblib/logger.py", 150, 22, "context_manager"),
    ("joblib/memory.py", 750, 22, "context_manager"),
    ("joblib/numpy_pickle.py", 599, 14, "context_manager"),
    ("joblib/numpy_pickle.py", 650, 10, "context_manager"),
    ("joblib/numpy_pickle.py", 735, 14, "context_manager"),
    ("joblib/numpy_pickle_compat.py", 156, 14, "context_manager"),
    ("joblib/numpy_pickle_compat.py", 230, 10, "context_manager"),
    ("requests/utils.py", 300, 14, "context_manager"),
    ("tinydb/storages.py", 32, 10, "context_manager"),
    ("tinydb/storages.py", 116, 24, "object_field"),
    ("toml/decoder.py", 133, 14, "context_manager"),
)


# Review the syntax census independently of the set of reported sites.
OTHER_CALLS = {
    ("click/_compat.py", 432, 18): "raw_descriptor",
    ("filelock/_soft.py", 27, 28): "raw_descriptor",
    ("filelock/_unix.py", 44, 18): "raw_descriptor",
    ("filelock/_windows.py", 28, 22): "raw_descriptor",
    ("click/_termui_impl.py", 729, 13): "browser",
    ("click/utils.py", 144, 24): "lazy_file_method",
    ("click/utils.py", 193, 9): "lazy_file_method",
}
UNRESOLVED = {("build/__main__.py", 276, 14): "relative_import_archive_with"}


def opening_calls(sources):
    """Enumerate spellings from Python syntax alone, including direct import aliases."""
    calls = {}
    for filename, data in sources:
        tree = ast.parse(data, filename)
        names = {"open", "fdopen"}
        aliases = {
            a.asname
            for node in ast.walk(tree)
            if isinstance(node, ast.ImportFrom)
            for a in node.names
            if a.name in names and a.asname
        }
        for node in ast.walk(tree):
            if not isinstance(node, ast.Call):
                continue
            func = node.func
            if (isinstance(func, ast.Name) and func.id in names | aliases) or (
                isinstance(func, ast.Attribute) and func.attr in names
            ):
                calls[filename, node.lineno, node.col_offset + 1] = ast.unparse(func)
    return calls


def audit_discovery(calls, labels):
    observed = {(s["file"], s["line"], s["column"]) for s in labels}
    expected = set(calls) - OTHER_CALLS.keys()
    if (
        expected - observed != UNRESOLVED.keys()
        or observed - expected
        or not OTHER_CALLS.keys() <= calls.keys()
    ):
        raise ValueError(f"Unreviewed call census: {expected ^ observed}")
    rows = [
        {
            "file": f,
            "line": line,
            "column": column,
            "callee": calls[key],
            "classification": OTHER_CALLS.get(key, UNRESOLVED.get(key, "direct_acquisition")),
            "detected": key in observed,
        }
        for key in sorted(calls)
        for f, line, column in [key]
    ]
    return {
        "candidates": len(calls),
        "direct_acquisitions": len(expected),
        "detected_acquisitions": len(observed),
        "calls": rows,
    }


def replay_click(source: bytes) -> list[dict]:
    """Observe both stream branches when path resolution raises at wrapping."""
    filename = "click/_compat.py"
    tree = ast.parse(source, filename)
    names = {"open_stream", "_wrap_io_open"}
    functions = [
        node for node in tree.body if isinstance(node, ast.FunctionDef) and node.name in names
    ]
    future = ast.ImportFrom(module="__future__", names=[ast.alias(name="annotations")], level=0)
    module = ast.fix_missing_locations(ast.Module(body=[future, *functions], type_ignores=[]))

    injected = OSError("path resolution failed")

    def missing_file(path):
        raise FileNotFoundError(path)

    def fail_realpath(path):
        raise injected

    fake_os = SimpleNamespace(
        fspath=os.fspath,
        fsdecode=os.fsdecode,
        stat=missing_file,
        path=SimpleNamespace(join=os.path.join, dirname=os.path.dirname, realpath=fail_realpath),
        O_RDWR=os.O_RDWR,
        O_CREAT=os.O_CREAT,
        O_EXCL=os.O_EXCL,
        open=lambda *_: 101,
    )
    records = []
    for mode, stream in (("wb", BytesIO()), ("w", StringIO())):
        open_calls = []

        def open_stream(fd, actual_mode, **kwargs):
            open_calls.append((fd, actual_mode, extract_stack(limit=2)[0].lineno))
            return stream

        def wrap_stream(*args):
            raise AssertionError("wrapper should not run after path resolution fails")

        namespace = {"os": fake_os, "open": open_stream, "_AtomicFile": wrap_stream}
        try:
            exec(compile(module, filename, "exec"), namespace)
            try:
                namespace["open_stream"]("target.txt", mode=mode, atomic=True)
            except OSError as exc:
                if (
                    exc is not injected
                    or len(open_calls) != 1
                    or open_calls[0][:2] != (101, mode)
                    or stream.closed
                ):
                    raise ValueError(f"{filename}: unexpected exceptional stream state") from exc
                line = open_calls[0][2]
                exception_line = next(
                    frame.lineno
                    for frame in extract_tb(exc.__traceback__)
                    if frame.filename == filename and frame.name == "open_stream"
                )
            else:
                raise ValueError(f"{filename}: injected exception did not propagate")
            records.append(
                {
                    "file": filename,
                    "line": line,
                    "mode": mode,
                    "owner": "open_stream",
                    "exit_kind": "raise",
                    "exception_line": exception_line,
                    "exit_line": exception_line,
                    "open_after_exception": not stream.closed,
                }
            )
        finally:
            stream.close()
    return records


def replay_terminal(source: bytes) -> list[dict]:
    """Run the POSIX generator with a synthetic terminal, including the caught error path."""
    filename = "click/_termui_impl.py"
    tree = ast.parse(source, filename)
    (function,) = (
        n
        for n in ast.walk(tree)
        if isinstance(n, ast.FunctionDef)
        and n.name == "raw_terminal"
        and any(isinstance(a, ast.Attribute) and a.attr == "tcgetattr" for a in ast.walk(n))
    )
    module = ast.Module(body=[function], type_ignores=[])

    class TerminalError(Exception):
        pass

    class Terminal(BytesIO):
        def fileno(self):
            return 101

    records = []
    for error in (TerminalError, OSError):
        events = {}

        def open_tty(path):
            if path != "/dev/tty":
                raise ValueError(path)
            events["line"] = extract_stack(limit=2)[0].lineno
            return stream

        def fail_settings(fd):
            if fd != 101:
                raise ValueError(fd)
            events["exception_line"] = extract_stack(limit=2)[0].lineno
            raise error("terminal settings unavailable")

        namespace = {
            "contextlib": contextlib,
            "sys": SimpleNamespace(stdin=None),
            "isatty": lambda _: False,
            "open": open_tty,
            "termios": SimpleNamespace(tcgetattr=fail_settings, error=TerminalError),
        }
        with Terminal() as stream:
            exec(
                compile(module, filename, "exec", flags=__future__.annotations.compiler_flag),
                namespace,
            )
            try:
                with namespace["raw_terminal"]():
                    raise AssertionError("unexpected successful context entry")
            except RuntimeError as exc:
                if error is not TerminalError or "didn't yield" not in str(exc):
                    raise
                kind, exit_line = "fallthrough", function.end_lineno
            except OSError:
                if error is not OSError:
                    raise
                kind, exit_line = "raise", events["exception_line"]
            if stream.closed or len(events) != 2:
                raise ValueError("unexpected terminal lifetime")
            records.append(
                {
                    "file": filename,
                    **events,
                    "owner": function.name,
                    "injected": error.__name__,
                    "exit_kind": kind,
                    "exit_line": exit_line,
                    "open_after_exception": not stream.closed,
                }
            )
    return records


def check_replays(packages, records):
    """Require a runtime witness for every reported exit in the pinned package set."""
    static = set()
    for package in packages:
        for diagnostic in package["diagnostics"]:
            for finding in diagnostic["findings"]:
                static.add(
                    (
                        diagnostic["file"],
                        finding["acquisition"]["line"],
                        finding["owner"],
                        finding["exit_kind"],
                        finding["exit_line"],
                        tuple(t["line"] for t in finding["trace"]),
                    )
                )
    for row in records:
        key = (row["file"], row["line"], row["owner"], row["exit_kind"], row["exit_line"])
        matches = [s for s in static if s[:5] == key and row["exception_line"] in s[5]]
        if len(matches) != 1 or not row["open_after_exception"]:
            raise ValueError(f"Runtime witness mismatch: {key}")
        static.remove(matches[0])
    if static:
        raise ValueError(f"Unverified findings: {static}")


def compare_labels(packages: list[dict]) -> list[dict]:
    """Match labels to reported coordinates and check in-scope outcomes."""
    observed = {}
    for package in packages:
        for site in package["sites"]:
            key = site["file"], site["line"], site["column"]
            observed[key] = site["has_finding"]
    labeled = {(file, line, column) for file, line, column, _ in LABELS}
    if labeled != observed.keys():
        missing = sorted(labeled - observed.keys())
        unlabeled = sorted(observed.keys() - labeled)
        raise ValueError(f"PyPI site list mismatch: missing={missing}, unlabeled={unlabeled}")

    comparisons = []
    for file, line, column, label in LABELS:
        has_finding = observed[file, line, column]
        if label != "object_field" and has_finding != (label == "injected_exception"):
            raise ValueError(f"{file}:{line}:{column}: finding disagrees with {label}")
        comparisons.append(
            {
                "file": file,
                "line": line,
                "column": column,
                "label": label,
                "has_finding": has_finding,
            }
        )
    return comparisons
