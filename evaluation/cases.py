"""Manually labeled cases. # site and # leak mark individual acquisition sites."""

from dataclasses import dataclass
from textwrap import dedent


@dataclass(frozen=True)
class Case:
    name: str
    category: str
    source: str

    @property
    def labels(self):
        return {i: "# leak" in line for i, line in enumerate(self.source.splitlines(), 1)
                if "# site" in line or "# leak" in line}


def case(name, category, source):
    return Case(name, category, dedent(source).strip() + "\n")


CASES = (
    case("forgot_close", "local", """
        def f(p):
            x = open(p)  # leak
    """),
    case("direct_close", "local", """
        def f(p):
            x = open(p)  # site
            x.close()
    """),
    case("discard", "local", """
        def f(p):
            open(p)  # leak
    """),
    case("overwritten", "aliases", """
        def f(p):
            x = open(p)  # leak
            x = None
    """),
    case("close_alias", "aliases", """
        def f(p):
            x = open(p)  # site
            y = x
            x = None
            y.close()
    """),
    case("wrong_handle", "aliases", """
        def f(p, external):
            x = open(p)  # leak
            alias = external
            alias.close()
    """),
    case("close_one_of_two", "aliases", """
        def f(p):
            x = open(p)  # leak
            y = open(p)  # site
            y.close()
    """),
    case("rebound_old_leaks", "aliases", """
        def f(p):
            x = open(p)  # leak
            x = open(p)  # site
            x.close()
    """),
    case("guarded_leak", "guards", """
        def f(p, flag: bool):
            x = open(p)  # leak
            if flag:
                x.close()
    """),
    case("complementary_guards", "guards", """
        def f(p, flag: bool):
            x = open(p)  # site
            if flag:
                x.close()
            if not flag:
                x.close()
    """),
    case("complementary_unannotated_guards", "guards", """
        def f(p, enabled):
            x = open(p)  # site
            if enabled:
                x.close()
            if not enabled:
                x.close()
    """),
    case("same_unannotated_guard", "guards", """
        def f(p, enabled):
            x = open(p)  # leak
            if enabled:
                x.close()
            if enabled:
                x.close()
    """),
    case("guard_alias_identity", "guards", """
        def f(p, flag: bool):
            saved = flag
            x = open(p)  # site
            if flag is True:
                x.close()
            if saved is False:
                x.close()
    """),
    case("guard_reassigned", "guards", """
        def f(p, flag: bool):
            x = open(p)  # leak
            if flag:
                x.close()
            flag = True
            if not flag:
                x.close()
    """),
    case("sentinel", "guards", """
        def f(p, flag: bool):
            x = None
            if flag:
                x = open(p)  # site
            if x is not None:
                x.close()
    """),
    case("walrus", "guards", """
        def f(p):
            if (x := open(p)) is not None:  # site
                x.close()
    """),
    case("with_expression", "unwind", """
        def f(p):
            with open(p) as x:  # site
                return x.read()
    """),
    case("with_alias_rebound", "unwind", """
        def f(p):
            x = open(p)  # site
            with x as alias:
                alias = None
                raise ValueError()
    """),
    case("with_acquisition_failure", "unwind", """
        def f(p):
            with open(p) as x, (  # site
                open(p)  # site
            ) as y:
                return x.read()
    """),
    case("read_throws", "unwind", """
        def f(p):
            x = open(p)  # leak
            data = x.read()
            x.close()
            return data
    """),
    case("finally_clean", "unwind", """
        def f(p):
            x = open(p)  # site
            try:
                return x.read()
            finally:
                x.close()
    """),
    case("try_except_recovers", "unwind", """
        def f(p):
            x = open(p)  # site
            try:
                x.read()
            except (OSError, UnicodeError):
                pass
            x.close()
    """),
    case("text_decode_escapes_oserror", "unwind", """
        def f(p):
            x = open(p, encoding="utf-8")  # leak
            try:
                x.read()
            except OSError:
                pass
            x.close()
    """),
    case("binary_read_oserror", "unwind", """
        def f(p):
            x = open(p, "rb")  # site
            try:
                x.read()
            except OSError:
                pass
            x.close()
    """),
    case("try_else_may_throw", "unwind", """
        def f(p):
            x = open(p)  # leak
            try:
                pass
            except OSError:
                x.close()
            else:
                x.read()
                x.close()
    """),
    case("bare_reraise", "unwind", """
        def f(p):
            x = open(p)  # leak
            try:
                raise OSError()
            except OSError:
                raise
    """),
    case("finally_replaces_return", "unwind", """
        def f(p):
            x = open(p)  # leak
            try:
                return x
            finally:
                return None
    """),
    case("later_open_throws", "unwind", """
        def f(p):
            x = open(p)  # leak
            y = open(p)  # site
            try:
                x.close()
            finally:
                y.close()
    """),
    case("helper_closes", "calls", """
        def finish(stream):
            stream.close()

        def f(p):
            x = open(p)  # site
            finish(x)
    """),
    case("helper_borrows", "calls", """
        def peek(stream):
            pass

        def f(p):
            x = open(p)  # leak
            peek(x)
    """),
    case("factory_dropped", "calls", """
        def create(path):
            return open(path)  # leak

        def f(p):
            create(p)
    """),
    case("factory_managed", "calls", """
        def create(path):
            return open(path)  # site

        def f(p):
            with create(p) as x:
                x.read()
    """),
    case("factory_forwarded", "calls", """
        def create(path):
            return open(path)  # site

        def f(p):
            return create(p)
    """),
    case("context_distinguishes_helpers", "calls", """
        def finish(stream, flag):
            if flag:
                stream.close()

        def f(p, flag: bool):
            x = open(p)  # site
            finish(x, flag)
            if not flag:
                x.close()
    """),
    case("named_default_binding", "calls", """
        def finish(stream, /, *, enabled=True):
            if enabled:
                stream.close()

        def f(p):
            x = open(p)  # site
            finish(x)
    """),
    case("returned_borrow", "calls", """
        def same(stream):
            return stream

        def f(p):
            x = open(p)  # site
            alias = same(x)
            alias.close()
    """),
    case("loop_recency", "loops", """
        def f(p):
            for _ in range(2):
                x = open(p)  # leak
            x.close()
    """),
    case("unknown_loop_recency", "loops", """
        def f(p, values):
            x = None
            for _ in values:
                x = open(p)  # leak
            if x is not None:
                x.close()
    """),
    case("loop_releases_each", "loops", """
        def f(p, items):
            for _ in items:
                x = open(p)  # site
                x.close()
    """),
    case("unknown_iterator_raises", "loops", """
        def f(p, items):
            x = open(p)  # leak
            for _ in items:
                pass
            x.close()
    """),
    case("next_raises_after_acquisition", "loops", """
        def f(p, items):
            x = None
            for _ in items:
                if x is None:
                    x = open(p)  # leak
            if x is not None:
                x.close()
    """),
    case("finally_cleans_iter_failure", "loops", """
        def f(p, items):
            x = open(p)  # site
            try:
                for _ in items:
                    pass
            finally:
                x.close()
    """),
    case("iterator_exhaustion_runs_else", "loops", """
        def f(p):
            x = open(p)  # site
            try:
                for _ in range(3, 0, -1):
                    pass
                else:
                    x.close()
            except StopIteration:
                return
    """),
    case("invalid_range_step", "loops", """
        def f(p):
            x = open(p)  # leak
            for _ in range(0, 5, 0):
                pass
            x.close()
    """),
    case("handled_range_failure", "loops", """
        def f(p):
            x = open(p)  # site
            try:
                range(0, 5, 0)
            except ValueError:
                x.close()
    """),
    case("list_iteration_via_alias", "loops", """
        def f(p):
            items = [1, 2]
            x = open(p)  # site
            for _ in items:
                pass
            x.close()
    """),
    case("break_runs_finally", "loops", """
        def f(p):
            while True:
                x = open(p)  # site
                try:
                    break
                finally:
                    x.close()
    """),
    case("continue_leaks", "loops", """
        def f(p, items):
            for _ in items:
                x = open(p)  # leak
                continue
    """),
    case("never_exits", "loops", """
        def f(p):
            x = open(p)  # site
            while True:
                pass
    """),
    case("pathlib", "apis", """
        from pathlib import Path

        def f(p: Path):
            stream = p.open()  # leak
    """),
    case("attribute_alias", "apis", """
        import io as mod

        def f(p):
            get = mod.open
            with get(p) as stream:  # site
                stream.read()
    """),
    case("local_import", "apis", """
        def f(p):
            from builtins import open as load
            x = load(p)  # leak
    """),
    case("borrower", "apis", """
        import json

        def f(p):
            x = open(p)  # leak
            result = json.load(x)
            x.close()
            return result
    """),
)
