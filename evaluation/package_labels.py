"""Ownership labels for the acquisition sites inspected in the pinned wheels."""

import ast
import os
from io import BytesIO, StringIO
from traceback import extract_tb
from types import SimpleNamespace

# Coordinates are one-based and refer to wheel sources. Object fields are
# classified separately because their lifetime extends beyond local analysis.
LABELS = (
    ("build/_builder.py", 62, 14, "context_manager"),
    ("click/_compat.py", 366, 16, "injected_exception"),
    ("click/_compat.py", 368, 12, "injected_exception"),
    ("click/_termui_impl.py", 635, 18, "context_manager"),
    ("click/_termui_impl.py", 652, 18, "context_manager"),
    ("click/utils.py", 139, 17, "explicit_close"),
    ("joblib/_store_backends.py", 470, 14, "context_manager"),
    ("joblib/compressor.py", 289, 24, "object_field"),
    ("joblib/logger.py", 125, 22, "context_manager"),
    ("joblib/logger.py", 150, 22, "context_manager"),
    ("joblib/numpy_pickle.py", 599, 14, "context_manager"),
    ("joblib/numpy_pickle.py", 650, 10, "context_manager"),
    ("joblib/numpy_pickle.py", 735, 14, "context_manager"),
    ("joblib/numpy_pickle_compat.py", 156, 14, "context_manager"),
    ("joblib/numpy_pickle_compat.py", 230, 10, "context_manager"),
    ("tinydb/storages.py", 32, 10, "context_manager"),
    ("tinydb/storages.py", 116, 24, "object_field"),
    ("toml/decoder.py", 133, 14, "context_manager"),
)


def replay_click(source: bytes) -> list[dict]:
    """Observe both stream branches when path resolution raises at wrapping."""
    filename = "click/_compat.py"
    tree = ast.parse(source, filename)
    names = {"open_stream", "_wrap_io_open"}
    functions = [node for node in tree.body if isinstance(node, ast.FunctionDef)
                 and node.name in names]
    future = ast.ImportFrom(module="__future__", names=[ast.alias(name="annotations")], level=0)
    module = ast.fix_missing_locations(ast.Module(body=[future, *functions], type_ignores=[]))

    injected = OSError("path resolution failed")

    def missing_file(path):
        raise FileNotFoundError(path)

    def fail_realpath(path):
        raise injected

    fake_os = SimpleNamespace(
        fspath=os.fspath, fsdecode=os.fsdecode, stat=missing_file,
        path=SimpleNamespace(join=os.path.join, dirname=os.path.dirname, realpath=fail_realpath),
        O_RDWR=os.O_RDWR, O_CREAT=os.O_CREAT, O_EXCL=os.O_EXCL, open=lambda *_: 101,
    )
    records = []
    for mode, line, stream in (("wb", 366, BytesIO()), ("w", 368, StringIO())):
        open_calls = []

        def open_stream(fd, actual_mode, **kwargs):
            open_calls.append((fd, actual_mode))
            return stream

        def wrap_stream(*args):
            raise AssertionError("wrapper should not run after path resolution fails")

        namespace = {"os": fake_os, "open": open_stream, "_AtomicFile": wrap_stream}
        try:
            exec(compile(module, filename, "exec"), namespace)
            try:
                namespace["open_stream"]("target.txt", mode=mode, atomic=True)
            except OSError as exc:
                if exc is not injected or open_calls != [(101, mode)] or stream.closed:
                    raise ValueError(f"{filename}:{line}: unexpected exceptional stream state") from exc
                exception_line = next(frame.lineno for frame in extract_tb(exc.__traceback__)
                                      if frame.filename == filename and frame.name == "open_stream")
            else:
                raise ValueError(f"{filename}:{line}: injected exception did not propagate")
            records.append({"file": filename, "line": line, "mode": mode,
                            "exception_line": exception_line, "open_after_exception": True})
        finally:
            stream.close()
    return records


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
        comparisons.append({"file": file, "line": line, "column": column,
                            "label": label, "has_finding": has_finding})
    return comparisons
