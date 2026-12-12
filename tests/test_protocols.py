"""Resource-specific acquisition and cleanup contracts."""

import sqlite3
import unittest
from io import BytesIO, TextIOWrapper
from textwrap import dedent

from closeflow import analyze


class ProtocolTests(unittest.TestCase):
    STREAMS = (
        ("import gzip as zipio", "zipio.open(p)"),
        ("from os import fdopen as wrap", "wrap(p)"),
        ("import codecs", "codecs.open(p, encoding='utf-8')"),
        ("from tokenize import open as source", "source(p)"),
        ("from io import FileIO", "FileIO(p)"),
        ("from tarfile import TarFile", "TarFile.open(p)"),
        ("import tarfile", "tarfile.open(p)"),
    )

    def test_library_acquisitions_and_context_exit(self):
        for imports, acquire in self.STREAMS:
            with self.subTest(acquire=acquire):
                uncovered = analyze(f"{imports}\ndef f(p):\n    {acquire}\n")
                self.assertEqual(len(uncovered.sites), 1)
                self.assertEqual({f.exit_kind for f in uncovered.findings}, {"fallthrough"})
                managed = analyze(f"{imports}\ndef f(p):\n    with {acquire}:\n        return\n")
                self.assertEqual(len(managed.sites), 1)
                self.assertEqual(managed.findings, ())

    def test_borrowed_method_keeps_receiver_until_call(self):
        for imports, acquire, method in (
            ("", "open(p)", "read"),
            ("", "open(p, 'wb')", "write"),
            ("import tarfile", "tarfile.open(p)", "getnames"),
            ("import sqlite3", "sqlite3.connect(p)", "commit"),
        ):
            with self.subTest(method=method):
                code = (
                    f"{imports}\ndef f(p):\n    h = {acquire}\n    op = h.{method}\n    h = None\n"
                )
                args = "b'x'" if method == "write" else ""
                result = analyze(code + f"    return op({args})\n")
                self.assertEqual({f.exit_kind for f in result.findings}, {"return", "raise"})
                self.assertFalse(result.coverage)
                self.assertEqual({f.exit_kind for f in analyze(code).findings}, {"fallthrough"})
                context = f"closing({acquire})" if method == "commit" else acquire
                managed = (
                    f"from contextlib import closing\n{imports}\ndef f(p):\n"
                    f"    with {context} as h:\n        op = h.{method}\n"
                )
                safe = analyze(managed + f"        return op({args})\n")
                self.assertEqual(len(safe.sites), 1)
                self.assertFalse(safe.findings or safe.coverage)

    def test_unbound_path_mode_and_forward_annotations(self):
        code = dedent("""\
            from pathlib import Path as P
            factory = P.open
            def f(p: "P"):
                h = factory(p, "rb")
                try:
                    h.read()
                except OSError:
                    pass
                h.close()
        """)
        binary = analyze(code)
        self.assertEqual(len(binary.sites), 1)
        self.assertFalse(binary.findings)
        text = analyze(code.replace('"rb"', '"r"'))
        self.assertIn("UnicodeDecodeError", text.findings[0].trace[-2].description)
        for module, annotation, use in (
            ("import pathlib as lib", "lib.Path", "p.parent.open()"),
            ("import socket as lib", "lib.socket", "p.makefile()"),
        ):
            code = f'{module}\ndef f(p: "{annotation}"):\n    lib = None\n    {use}\n'
            self.assertEqual(len(analyze(code).findings), 1)

    def test_module_aliases_respect_shadowing_and_reassignment(self):
        prefix = "import gzip\nreader = gzip.open\nload: object = reader\n"
        body = "def f(p):\n    load(p)\n"
        self.assertEqual(len(analyze(prefix + body).findings), 1)
        for variant in (
            body.replace("f(p)", "f(p, load)"),
            "load = other\n" + body,
            "def reset():\n    global load\n    load = other\n" + body,
        ):
            self.assertFalse(analyze(prefix + variant).sites)

    def test_definition_time_calls_are_outside_function_lifetime(self):
        for statement in (
            "def f(h=open(p)): pass",
            "def f(*, h=open(p)): pass",
            "f = lambda h=open(p): h",
            "@wrap(open(p))\ndef f(): pass",
        ):
            result = analyze(statement)
            self.assertEqual(result.sites, ())
            self.assertEqual([note.function for note in result.coverage], ["<module>"])
        unresolved = analyze("def f(obj):\n    obj.open()")
        self.assertFalse(unresolved.sites)
        self.assertIn("unresolved", unresolved.coverage[0].reason)

    def test_contextmanager_injected_exception_and_finally(self):
        prefix = "from contextlib import contextmanager as cm\n@cm\ndef f():\n    h = open('x')\n"
        for body, leaks in (
            ("    yield h\n    h.close()\n", True),
            ("    try:\n        yield h, 1\n    finally:\n        h.close()\n", False),
        ):
            code = prefix + body
            result = analyze(code)
            self.assertEqual(len(result.sites), 1)
            self.assertEqual([f.exit_kind for f in result.findings], ["raise"] if leaks else [])
            with BytesIO() as stream:
                namespace = {"open": lambda _: stream}
                exec(code, namespace)
                with self.assertRaises(OSError):
                    with namespace["f"]():
                        raise OSError("client failure")
                self.assertEqual(not stream.closed, leaks)

    def test_generators_outside_context_protocol(self):
        for code in (
            "def f():\n    yield open('x')",
            "from contextlib import contextmanager\n@contextmanager\ndef f():\n    yield from open('x')",
            "def contextmanager(f): return f\n@contextmanager\ndef f():\n    yield open('x')",
        ):
            result = analyze(code)
            self.assertFalse(result.sites)
            self.assertIn("generator", result.coverage[0].reason)

    def test_platform_guard_and_nested_declaration(self):
        result = analyze(
            dedent("""\
            if platform:
                def f():
                    def inner():
                        pass
                    open("x")
        """)
        )
        self.assertEqual([f.acquisition.line for f in result.findings], [5])
        self.assertIn("FunctionDef", result.coverage[0].reason)

    def test_socket_stream_and_unresolved_receiver(self):
        for declaration, expression in (
            ("def f(sock: socket.socket):\n", "    sock.makefile('rb')\n"),
            ("def f():\n", "    sock = socket.socket()\n    sock.makefile('rb')\n"),
        ):
            result = analyze("import socket\n" + declaration + expression)
            self.assertEqual(len(result.sites), 1)
            self.assertEqual(len(result.findings), 1)
        for calls in ("    sock.makefile()\n", "    factory = sock.makefile\n    factory()\n"):
            with self.subTest(calls=calls):
                unresolved = analyze("def f(sock):\n" + calls)
                self.assertEqual(unresolved.sites, ())
                self.assertIn("makefile receiver", unresolved.coverage[0].reason)

    def test_bound_socket_factory_retains_receiver_after_rebinding(self):
        source = dedent("""\
            import socket
            def f(sock: socket.socket):
                factory = sock.makefile
                sock = None
                stream = factory("rb")
                return stream.read()
        """)
        result = analyze(source)
        self.assertEqual({s.line for s in result.sites}, {5})
        self.assertEqual({f.exit_kind for f in result.findings}, {"return", "raise"})
        self.assertEqual(result.coverage, ())

    def test_bound_path_factory_and_close_keep_the_owned_object(self):
        source = dedent("""\
            from pathlib import Path
            def f(path: Path):
                factory = path.open
                stream = factory("rb")
                release = stream.close
                stream = None
                release()
        """)
        result = analyze(source)
        self.assertEqual(len(result.sites), 1)
        self.assertEqual(result.findings, ())

    def test_bound_close_is_not_a_release_until_invoked(self):
        source = "def f(p):\n    stream = open(p)\n    release = stream.close\n"
        self.assertEqual({f.exit_kind for f in analyze(source).findings}, {"fallthrough"})

    def test_sqlite_context_ends_transaction_and_keeps_connection(self):
        source = dedent("""\
            import sqlite3
            def f():
                with sqlite3.connect(":memory:") as conn:
                    conn.execute("select 1")
        """)
        result = analyze(source)
        self.assertEqual(len(result.sites), 1)
        self.assertIn("fallthrough", {f.exit_kind for f in result.findings})
        conn = sqlite3.connect(":memory:")
        try:
            with conn:
                conn.execute("select 1")
            self.assertEqual(conn.execute("select 1").fetchone(), (1,))
        finally:
            conn.close()

    def test_closing_context_releases_sqlite_connection(self):
        source = dedent("""\
            from contextlib import closing
            from sqlite3 import connect as db
            def f():
                with closing(db(":memory:")) as conn:
                    conn.execute("select 1")
        """)
        result = analyze(source)
        self.assertEqual(len(result.sites), 1)
        self.assertEqual(result.findings, ())

    def test_known_out_of_scope_acquisition_has_coverage_note(self):
        raw = analyze("import os\ndef f(p):\n    os.open(p, os.O_RDONLY)\n")
        self.assertEqual(raw.sites, ())
        self.assertIn("unmodeled acquisition: os.open", raw.coverage[0].reason)
        module = analyze("import gzip\nhandle = gzip.open('sample.gz')\n")
        self.assertEqual(module.coverage[0].function, "<module>")
        self.assertIn("gzip.open", module.coverage[0].reason)

    def test_text_decode_failure_has_an_exception_trace(self):
        code = dedent("""\
            def f(p):
                x = open(p, encoding="utf-8")
                try:
                    x.read()
                except OSError:
                    pass
                x.close()
        """)
        with TextIOWrapper(BytesIO(b"\xff"), encoding="utf-8") as stream:
            namespace = {"open": lambda *_, **__: stream}
            exec(compile(code, "<decode-test>", "exec"), namespace)
            with self.assertRaises(UnicodeDecodeError):
                namespace["f"]("ignored")
            self.assertFalse(stream.closed)
        (finding,) = analyze(code).findings
        self.assertIn("UnicodeDecodeError", finding.trace[-2].description)

    def test_local_dictionary_key_reads_can_complete_normally(self):
        result = analyze(
            dedent("""\
            def f(p):
                rows = {"a": 1}
                x = open(p)
                for key in rows:
                    last = key
                x.close()
        """)
        )
        self.assertEqual(result.findings, ())
