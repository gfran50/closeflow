"""Independent concrete oracle for generated, trusted Python snippets."""

from itertools import product
from textwrap import indent
import sys


def generated_cases():
    helper = "def finish(stream):\n    stream.close()\n\n"
    bodies = {
        "read": "alias.read()",
        "branch_return": "if flag:\n    return None\nalias.read()",
        "branch_raise": "if flag:\n    raise RuntimeError('explicit')\nalias.read()",
        "branch_rebind": "if flag:\n    stream = None\nalias.read()",
    }
    for body, cleanup, assigns in product(bodies, ("none", "direct", "helper", "finally", "with"),
                                         ("alias", "same")):
        lines = ["def entry(flag: bool):"]
        if cleanup == "with":
            lines += ["    with open('a') as stream:  # site", "        alias = stream"]
            lines.append(indent(bodies[body], "        "))
        else:
            lines += ["    stream = open('a')  # site", "    alias = stream"]
            closed = "alias" if assigns == "alias" else "stream"
            if cleanup == "finally":
                lines += ["    try:", indent(bodies[body], "        "), "    finally:",
                          f"        if {closed} is not None:",
                          f"            finish({closed})"]
            else:
                lines.append(indent(bodies[body], "    "))
                if cleanup in {"direct", "helper"}:
                    stmt = f"{closed}.close()" if cleanup == "direct" else f"finish({closed})"
                    lines += [f"    if {closed} is not None:", f"        {stmt}"]
        # Use a distinct guard shape in the second group of managed cases.
        if cleanup == "with" and assigns == "same":
            lines.append("    if flag:\n        return None")
        yield f"{body}/{cleanup}/{assigns}", helper + "\n".join(lines) + "\n"

    for count, use_with, abort_early in product(range(4), (False, True), (False, True)):
        head = "def entry(flag: bool):\n    for _ in range(" + str(count) + "):\n"
        if use_with:
            body = "        with open('a') as stream:  # site\n            stream.read()\n"
            body += "            if flag:\n                break\n" if abort_early else ""
        else:
            body = "        stream = open('a')  # site\n        stream.read()\n"
            body += "        if flag:\n            break\n" if abort_early else ""
            body += "        stream.close()\n"
        yield f"loop/{count}/{use_with}/{abort_early}", head + body

    for count, maintain_old in product((0, 1, 2, 3), (False, True)):
        source = (
            "def entry(flag: bool):\n"
            "    stream = None\n"
            "    try:\n"
            f"        for _ in range({count}):\n"
            + ("            if stream is not None:\n                stream.close()\n"
               if maintain_old else "")
            + "            stream = open('a')  # site\n"
            "    finally:\n"
            "        if stream is not None:\n"
            "            stream.close()\n"
        )
        yield f"overwrite/{count}/{maintain_old}", source


class FakeStream:
    def __init__(self, opened_at, step):
        self.opened_at = opened_at
        self.step = step
        self.closed = False

    def read(self):
        self.step()
        return "data"

    def close(self):
        self.closed = True
        self.step()

    def __enter__(self):
        return self

    def __exit__(self, *_):
        self.close()


def concrete_oracle(source):
    """Explore both Boolean inputs and every I/O failure schedule up to 9 operations."""
    code = compile(source, "<generated-case>", "exec")
    leaks = set()
    runs = 0
    for flag in (False, True):
        def run(fail_mask):
            opened = []
            counter = 0

            def step():
                nonlocal counter
                should_fail = bool(fail_mask & (1 << counter))
                counter += 1
                assert counter <= 9, "generator exceeded the exhaustive schedule bound"
                if should_fail:
                    raise OSError("synthetic I/O failure")

            def open_fake(_):
                step()
                handle = FakeStream(sys._getframe(1).f_lineno, step)
                opened.append(handle)
                return handle

            env = {"open": open_fake}
            exec(code, env)
            transferred = None
            try:
                transferred = env["entry"](flag)
            except (OSError, RuntimeError):
                pass
            leaks.update(f.opened_at for f in opened if not f.closed and f is not transferred)

        # Unused bits model identical runs for traces that finish early.
        for mask in range(1 << 9):
            run(mask)
            runs += 1
    return leaks, runs
