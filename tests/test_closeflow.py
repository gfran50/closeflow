import json
from io import BytesIO
from pathlib import Path
import subprocess
import sys
import tempfile
from textwrap import dedent
import unittest

from closeflow import Options, analyze
from evaluation.cases import CASES


class OwnershipTests(unittest.TestCase):
    def test_labeled_cases(self):
        for case in CASES:
            with self.subTest(case=case.name):
                result = analyze(case.source)
                expected = {i for i, leak in case.labels.items() if leak}
                self.assertEqual({f.acquisition.line for f in result.findings}, expected)
                self.assertEqual({s.line for s in result.sites}, set(case.labels))
                self.assertFalse(result.truncated)

    def test_acquisitions_on_same_line_keep_distinct_columns(self):
        result = analyze("def f(p):\n    left = open(p); right = open(p); right.close()\n")
        self.assertEqual(len(result.sites), 2)
        self.assertEqual(len({site.column for site in result.sites}), 2)
        self.assertEqual({f.acquisition for f in result.findings}, {result.sites[0]})

    def test_context_tracks_manager_when_local_is_reassigned(self):
        result = analyze(dedent("""
            def f(p):
                with open(p) as resource:
                    resource = open(p)
        """))
        self.assertEqual({f.acquisition.line for f in result.findings}, {4})
        self.assertEqual({f.exit_kind for f in result.findings}, {"fallthrough", "raise"})

    def test_shadowed_open(self):
        for source in (
            "def f(open, p):\n    return open(p)\n",
            "def open(p): pass\ndef f(p):\n    x = open(p)\n",
            "def f(p):\n    open = lambda p: None\n    x = open(p)\n",
        ):
            with self.subTest(source=source):
                self.assertEqual(analyze(source).sites, ())

    def test_acquirer_through_imported_alias(self):
        self.assertEqual(len(analyze("from io import open as io_open\n"
                                     "def f(path): io_open(path)\n").findings), 1)

    def test_escape_boundary_reported(self):
        result = analyze("def f(self, p):\n    self.stream = open(p)\n")
        self.assertEqual(result.findings, ())
        self.assertIn("write to attribute", result.coverage[0].reason)

    def test_unsupported_scope_reported(self):
        result = analyze("async def f(p):\n    open(p)\n")
        self.assertEqual(result.sites, ())
        self.assertIn("async", result.coverage[0].reason)

    def test_nested_open_is_reported_as_outside_model(self):
        result = analyze("def f(p):\n    def inner():\n        return open(p)\n    return inner\n")
        self.assertEqual(result.sites, ())
        self.assertIn("FunctionDef", result.coverage[0].reason)

    def test_state_budget_cannot_look_like_clean_scan(self):
        result = analyze("def f(p):\n    x = open(p)\n", options=Options(state_limit=1))
        self.assertEqual(result.states, 1)
        self.assertTrue(result.truncated)

    def test_summary_budget_preserves_the_callers_remaining_analysis(self):
        source = dedent("""\
            def inner():
                pass
                pass
                pass
                pass
                pass
            def helper():
                inner()
            def f(p):
                helper()
                open(p)
        """)
        result = analyze(source, options=Options(summary_limit=4))
        self.assertFalse(result.truncated)
        self.assertEqual({f.acquisition.line for f in result.findings}, {11})
        self.assertEqual({c.reason for c in result.coverage},
                         {"call summary budget exhausted for helper"})

    def test_witness_has_callee_acquisition_and_caller_exit(self):
        result = analyze("def factory(p):\n    return open(p)\ndef use(p):\n    factory(p)\n")
        finding, = result.findings
        self.assertEqual((finding.acquisition.function, finding.owner), ("factory", "use"))
        self.assertTrue(any("call factory" in e.description for e in finding.trace))
        self.assertIn("exits", finding.trace[-1].description)

    def test_dead_short_circuit(self):
        result = analyze("def f(p):\n    False and open(p)\n    0 and open(p)\n    1 or open(p)\n")
        self.assertEqual(result.sites, ())

    def test_module_initializers_are_not_executed(self):
        result = analyze("raise RuntimeError('do not run')\ndef f(p): open(p)\n")
        self.assertEqual(len(result.findings), 1)

    def test_pep263_source_encoding(self):
        result = analyze("# coding: latin-1\ndef f(p):\n    open(p)  # café\n".encode("latin-1"))
        self.assertEqual(len(result.findings), 1)

    def test_iterator_edges_explain_creation_and_next_failures(self):
        creation = analyze(dedent("""\
            def f(p, rows):
                x = open(p)
                for _ in rows:
                    pass
                x.close()
        """))
        finding, = creation.findings
        self.assertEqual((finding.exit_kind, finding.exit_line), ("raise", 3))
        self.assertIn("iter() may raise", [event.description for event in finding.trace])

        advance = analyze(dedent("""\
            def f(p, rows):
                x = None
                for _ in rows:
                    if x is None:
                        x = open(p)
                if x is not None:
                    x.close()
        """))
        finding, = advance.findings
        self.assertEqual((finding.acquisition.line, finding.exit_line), (5, 3))
        self.assertIn("next() may raise", [event.description for event in finding.trace])

    def test_iterator_runtime_exception_leaves_a_handle_open(self):
        source = dedent("""\
            def f(p, rows):
                x = None
                for _ in rows:
                    if x is None:
                        x = open(p)
                if x is not None:
                    x.close()
        """)

        def rows():
            yield 1
            raise RuntimeError("iterator failed")

        with BytesIO() as stream:
            namespace = {"open": lambda _: stream}
            exec(compile(source, "<iterator-test>", "exec"), namespace)
            with self.assertRaisesRegex(RuntimeError, "iterator failed"):
                namespace["f"]("ignored", rows())
            self.assertFalse(stream.closed)
        self.assertEqual({f.exit_kind for f in analyze(source).findings}, {"raise"})

    def test_stop_iteration_does_not_escape_next_as_an_exception(self):
        source = dedent("""\
            def f(p, rows):
                x = None
                try:
                    for _ in rows:
                        if x is None:
                            x = open(p)
                except StopIteration:
                    return
                except BaseException:
                    if x is not None:
                        x.close()
                    raise
                if x is not None:
                    x.close()
        """)
        self.assertEqual(analyze(source).findings, ())

    def test_unknown_range_arguments_are_checked_before_iteration(self):
        source = dedent("""\
            def f(p, amount):
                x = open(p)
                for _ in range(amount):
                    pass
                x.close()
        """)
        finding, = analyze(source).findings
        self.assertEqual(finding.exit_kind, "raise")
        self.assertIn("range argument conversion may raise",
                      [event.description for event in finding.trace])

    def test_builtin_text_has_no_opaque_iteration_edge(self):
        source = dedent("""\
            def f(p):
                letters = "abc"
                x = open(p)
                for letter in letters:
                    pass
                x.close()
        """)
        self.assertEqual(analyze(source).findings, ())

    def test_dict_size_change_can_raise_on_next(self):
        source = dedent("""\
            def f(p):
                rows = {"a": 1, "b": 2}
                x = open(p)
                for key in rows:
                    del rows[key]
                x.close()
        """)
        finding, = analyze(source).findings
        self.assertEqual((finding.exit_kind, finding.exit_line), ("raise", 4))
        self.assertIn("next() may raise", [event.description for event in finding.trace])

    def test_inferred_truth_contract_is_visible_and_opt_out_is_safe(self):
        source = dedent("""\
            def f(p, enabled):
                x = open(p)
                if enabled:
                    x.close()
                if not enabled:
                    x.close()
        """)
        stable = analyze(source)
        self.assertEqual(stable.findings, ())
        note, = stable.coverage
        self.assertIn("stable truthiness", note.reason)

        class Toggle:
            value = True

            def __bool__(self):
                self.value = not self.value
                return self.value

        with BytesIO() as stream:
            namespace = {"open": lambda _: stream}
            exec(compile(source, "<dynamic-truth-test>", "exec"), namespace)
            namespace["f"]("ignored", Toggle())
            self.assertFalse(stream.closed)
        dynamic = analyze(source, options=Options(infer_guards=False))
        self.assertEqual({f.exit_kind for f in dynamic.findings}, {"fallthrough"})
        self.assertEqual(dynamic.coverage, ())

    def test_exposed_parameter_is_not_treated_as_a_stable_truth_value(self):
        source = dedent("""\
            def f(p, enabled, observer):
                observer(enabled)
                x = open(p)
                if enabled:
                    x.close()
                if not enabled:
                    x.close()
        """)
        result = analyze(source)
        self.assertEqual({f.exit_kind for f in result.findings}, {"fallthrough"})
        self.assertEqual(result.coverage, ())


class CommandTests(unittest.TestCase):
    def cli(self, *args):
        return subprocess.run([sys.executable, "-m", "closeflow", *map(str, args)],
                              capture_output=True, text=True, check=False)

    def test_exit_codes_and_json(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "a.py").write_text("def f(p): open(p)\n", encoding="utf-8")
            (root / ".venv").mkdir()
            (root / ".venv" / "broken.py").write_text("this is invalid !", encoding="utf-8")
            result = self.cli("--format", "json", "--check", root, root / "a.py")
            self.assertEqual(result.returncode, 1, result.stderr)
            data = json.loads(result.stdout)
            self.assertEqual(data["schema_version"], 1)
            self.assertEqual(len(data["files"]), 1)
            self.assertEqual(len(data["files"][0]["findings"]), 1)
            self.assertEqual(self.cli("--state-limit", 1, root).returncode, 2)
            self.assertEqual(self.cli(root).returncode, 0)
            (root / "broken.py").write_text("return 0", encoding="utf-8")
            self.assertEqual(self.cli(root).returncode, 2)

    def test_strict_coverage(self):
        with tempfile.TemporaryDirectory() as directory:
            file = Path(directory) / "data.py"
            file.write_text("def f(self,p): self.a = open(p)\n", encoding="utf-8")
            self.assertEqual(self.cli("--strict-coverage", file).returncode, 2)

    def test_annotated_guards_only(self):
        with tempfile.TemporaryDirectory() as directory:
            file = Path(directory) / "data.py"
            file.write_text(dedent("""\
                def f(path, enabled):
                    stream = open(path)
                    if enabled:
                        stream.close()
                    if not enabled:
                        stream.close()
            """), encoding="utf-8")
            self.assertEqual(self.cli("--check", file).returncode, 0)
            self.assertEqual(self.cli("--strict-coverage", file).returncode, 2)
            self.assertEqual(self.cli("--annotated-guards-only", "--check", file).returncode, 1)


if __name__ == "__main__":
    unittest.main()
