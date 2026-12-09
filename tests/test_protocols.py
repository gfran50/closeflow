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

    def test_socket_stream_and_unresolved_receiver(self):
        for declaration, expression in (
            ("def f(sock: socket.socket):\n", "    sock.makefile('rb')\n"),
            ("def f():\n", "    sock = socket.socket()\n    sock.makefile('rb')\n"),
        ):
            result = analyze("import socket\n" + declaration + expression)
            self.assertEqual(len(result.sites), 1)
            self.assertEqual(len(result.findings), 1)
        unresolved = analyze("def f(sock):\n    sock.makefile()\n")
        self.assertIn("makefile receiver", unresolved.coverage[0].reason)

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
