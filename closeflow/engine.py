"""Ownership transfer semantics and structured control-flow fixed points."""

import ast
import builtins
from collections import deque
from dataclasses import replace

from .frontend import Module, bind_call, literal, literal_range, truth_only_parameters
from .model import (
    Atom, Coverage, Finding, Flow, Guard, Options, Result, Site, State, Symbol,
    extend_trace,
)

OPENERS = {"builtins.open", "io.open"}
PATH_TYPES = {"pathlib.Path", "pathlib.PosixPath", "pathlib.WindowsPath"}
API_SYMBOLS = OPENERS | PATH_TYPES
IO_METHODS = {
    "read", "read1", "readinto", "readline", "readlines", "write", "writelines",
    "flush", "seek", "tell", "truncate", "fileno", "isatty", "readable",
    "writable", "seekable",
}
BORROWERS = {"json.load", "json.dump", "pickle.load", "pickle.dump", "marshal.load", "marshal.dump",
             "shutil.copyfileobj", "builtins.print", "builtins.len"}
FILE_VALUES = {Atom.TRACKED, Atom.OTHER_FILE}
ITERABLE_DISPLAYS = (ast.List, ast.Tuple, ast.Set, ast.Dict)
BUILTIN_ITERABLES = {Atom.BUILTIN_ITERABLE, Atom.EMPTY_TEXT, Atom.NONEMPTY_TEXT}
NON_ITERABLE = {Atom.NONE, Atom.TRUE, Atom.FALSE, Atom.PATH}
NEXT_ERROR = "iterator"
STANDARD_STREAMS = {f"sys.{name}{suffix}"
                    for name in ("stdin", "stdout", "stderr") for suffix in ("", ".buffer")}


def unique(flows):
    return tuple(dict.fromkeys(flows))


def raised(state, error, line, description):
    return Flow(state.note(line, description), "raise", error=error, line=line)


def exception_type(name):
    if name is None or not name.startswith("builtins."):
        return None
    cls = getattr(builtins, name.rsplit(".", 1)[1], None)
    if isinstance(cls, type) and issubclass(cls, BaseException):
        return cls
    return None


class StateLimit(Exception):
    pass


class SummaryLimit(Exception):
    def __init__(self, deadline):
        self.deadline = deadline


class Analyzer:
    def __init__(self, tree, options):
        self.module = Module(tree)
        self.options = options
        self.states = 0
        self.coverage = set()
        self.sites = set()
        self.findings = {}
        self.summaries = {}
        self.summary_deadline = None

    def run(self):
        truncated = False
        roots = self.module.acquisition_roots(OPENERS)
        for scope in self.module.scopes:
            node = scope.node
            if node.lineno not in roots:
                continue
            if isinstance(node, ast.AsyncFunctionDef) or scope.bindings.suspends:
                self.unsupported(scope, node, "async function or generator")
                continue
            if node.args.defaults or node.args.kw_defaults:
                for expr in (*node.args.defaults, *node.args.kw_defaults):
                    if expr is not None and any(isinstance(n, ast.Call) for n in ast.walk(expr)):
                        self.unsupported(scope, expr, "call evaluated in default argument")
            arguments = (*node.args.posonlyargs, *node.args.args, *node.args.kwonlyargs)
            inferred = set()
            if self.options.correlate_guards and self.options.infer_guards:
                inferred = truth_only_parameters(scope)
            env = {}
            for arg in arguments:
                annotation = arg.annotation
                is_bool = ((isinstance(annotation, ast.Name) and annotation.id == "bool")
                           or (isinstance(annotation, ast.Constant) and annotation.value == "bool"))
                if is_bool and "bool" not in self.module.bound and not self.module.wildcard:
                    env[arg.arg] = Guard(f"{scope.name}@{node.lineno}:{arg.arg}")
                elif arg.arg in inferred:
                    env[arg.arg] = Guard(f"{scope.name}@{node.lineno}:{arg.arg}")
                    self.unsupported(scope, arg,
                                     f"assumes stable truthiness for unannotated parameter {arg.arg!r}")
                elif (annotation is not None
                      and self.module.resolve(annotation, scope, State()) in PATH_TYPES):
                    env[arg.arg] = Atom.PATH
            try:
                self.solve_scope(scope, State(env=tuple(sorted(env.items()))), (node.lineno,))
            except StateLimit:
                self.unsupported(scope, node, "file state budget exhausted")
                truncated = True
                break
        return Result(tuple(self.findings[key] for key in sorted(self.findings)),
                      tuple(sorted(self.coverage)), tuple(sorted(self.sites)), self.states,
                      sum(summary is not None for summary in self.summaries.values()), truncated)

    def tick(self):
        if self.states >= self.options.state_limit:
            raise StateLimit
        if self.summary_deadline is not None and self.states >= self.summary_deadline:
            raise SummaryLimit(self.summary_deadline)
        self.states += 1

    def unsupported(self, scope, node, reason):
        self.coverage.add(Coverage(scope.name, node.lineno, reason))

    def solve_scope(self, scope, start, stack):
        end = scope.node.end_lineno or scope.node.lineno
        exits = []
        for flow in self.block(scope.node.body, (Flow(start),), scope, stack):
            state = flow.state
            if flow.kind == "next":
                flow = Flow(state, "return", line=end)
                exit_kind = "fallthrough"
            else:
                exit_kind = flow.kind
            if state.live and state.site != start.site:
                if flow.kind == "return" and flow.value is Atom.TRACKED:
                    state = state.note(flow.line, f"{scope.name} returns ownership")
                else:
                    key = (state.site, scope.name, exit_kind)
                    evidence = state.note(flow.line, f"{scope.name} exits with this handle open")
                    finding = Finding(state.site, scope.name, exit_kind, flow.line, evidence.trace)
                    current = self.findings.get(key)
                    if current is None or len(finding.trace) < len(current.trace):
                        self.findings[key] = finding
                    state = replace(state, live=False)
            exits.append(replace(flow, state=state))
        return unique(exits)

    def block(self, body, inputs, scope, stack):
        flows = inputs
        for stmt in body:
            outputs = []
            for flow in flows:
                if flow.kind != "next":
                    outputs.append(flow)
                else:
                    self.tick()
                    outputs.extend(self.statement(stmt, flow.state, scope, stack))
            flows = unique(outputs)
            if not any(flow.kind == "next" for flow in flows):
                break
        return flows

    def statement(self, node, state, scope, stack):
        if isinstance(node, ast.Expr):
            return self.discard(self.expr(node.value, state, scope, stack))
        if isinstance(node, (ast.Assign, ast.AnnAssign, ast.AugAssign)):
            return self.assignment(node, state, scope, stack)
        if isinstance(node, ast.If):
            outputs = []
            for result in self.condition(node.test, state, scope, stack):
                if result.kind != "next":
                    outputs.append(result)
                    continue
                truth = result.value is Atom.TRUE
                branch = node.body if truth else node.orelse
                traced = result.state.note(node.lineno, f"if condition is {truth}")
                outputs.extend(self.block(branch, (Flow(traced),), scope, stack))
            return outputs
        if isinstance(node, ast.Return):
            return [replace(f, kind="return", line=node.lineno) if f.kind == "next" else f
                    for f in self.expr(node.value, state, scope, stack)]
        if isinstance(node, ast.Raise):
            value = node.exc.func if isinstance(node.exc, ast.Call) else node.exc
            name = self.module.resolve(value, scope, state) if value is not None else None
            cls = exception_type(name)
            error = cls.__name__ if cls else "?"
            if node.exc is None:
                error = state.active_error or "?"
            parts = []
            if isinstance(node.exc, ast.Call):
                parts.extend(node.exc.args)
                parts.extend(kw.value for kw in node.exc.keywords)
            elif node.exc is not None and not isinstance(node.exc, ast.Name):
                parts.append(node.exc)
            if node.cause is not None:
                parts.append(node.cause)
            return [failure if failure else raised(current, error, node.lineno, f"raise {error}")
                    for current, _, failure in self.values(parts, state, scope, stack)]
        if isinstance(node, ast.Assert):
            outputs = []
            for f in self.condition(node.test, state, scope, stack):
                if f.kind != "next":
                    outputs.append(f)
                elif f.value is Atom.TRUE:
                    outputs.append(Flow(f.state))
                else:
                    outputs.extend(g if g.kind != "next" else raised(
                        g.state, "AssertionError", node.lineno, "assertion fails")
                        for g in self.expr(node.msg, f.state, scope, stack))
            return outputs
        if isinstance(node, (ast.Try, ast.With, ast.While, ast.For)):
            if isinstance(node, ast.Try):
                return self.try_block(node, state, scope, stack)
            if isinstance(node, ast.With):
                return self.with_items(node.items, node.body, state, scope, stack)
            return self.loop(node, state, scope, stack)
        if isinstance(node, (ast.Break, ast.Continue)):
            kind = "break" if isinstance(node, ast.Break) else "continue"
            return (Flow(state.note(node.lineno, kind), kind, line=node.lineno),)
        if isinstance(node, ast.Delete):
            outputs = (Flow(state),)
            for target in node.targets:
                outputs = tuple(f for previous in outputs for f in (
                    self.store(target, Atom.UNKNOWN, previous.state, scope, stack)
                    if previous.kind == "next" else (previous,)))
            return outputs
        if isinstance(node, (ast.Import, ast.ImportFrom)):
            for item in node.names:
                name = item.asname or item.name.split(".")[0]
                if isinstance(node, ast.Import):
                    target = item.name if item.asname else name
                elif node.module and node.level == 0:
                    target = f"{node.module}.{item.name}"
                else:
                    target = None
                state = state.bind(name, Symbol(target) if target else Atom.UNKNOWN)
            return (Flow(state),)
        if isinstance(node, (ast.Pass, ast.Global, ast.Nonlocal)):
            return (Flow(state),)
        self.unsupported(scope, node, f"unsupported statement: {type(node).__name__}")
        return ()

    @staticmethod
    def discard(flows):
        return tuple(Flow(f.state) if f.kind == "next" else f for f in flows)

    def assignment(self, node, state, scope, stack):
        if node.value is None:
            return (Flow(state),)
        targets = node.targets if isinstance(node, ast.Assign) else (node.target,)
        if isinstance(node, ast.AugAssign):
            outputs = []
            for current, _, failure in self.values((node.target, node.value), state, scope, stack):
                if failure:
                    outputs.append(failure)
                else:
                    outputs.extend(self.store(node.target, Atom.UNKNOWN, current, scope, stack))
            return outputs
        outputs = []
        for f in self.expr(node.value, state, scope, stack):
            if f.kind != "next":
                outputs.append(f)
                continue
            states = (Flow(f.state),)
            for target in targets:
                states = tuple(g for previous in states for g in (
                    self.store(target, f.value, previous.state, scope, stack)
                    if previous.kind == "next" else (previous,)))
            outputs.extend(states)
        return outputs

    def store(self, target, value, state, scope, stack):
        if isinstance(target, ast.Name):
            if target.id in scope.bindings.external and value is Atom.TRACKED:
                state = self.escape(state, target, scope, "write to nonlocal or global name")
            elif state.live and state.lookup(target.id) is Atom.TRACKED and value is not Atom.TRACKED:
                state = state.note(target.lineno, f"rebind {target.id}, which referred to the handle")
            return (Flow(state.bind(target.id, value)),)
        if isinstance(target, (ast.Tuple, ast.List)):
            outputs = (Flow(state),)
            for child in target.elts:
                outputs = tuple(g for f in outputs for g in (
                    self.store(child, Atom.UNKNOWN, f.state, scope, stack)
                    if f.kind == "next" else (f,)))
            return outputs
        if isinstance(target, ast.Starred):
            return self.store(target.value, Atom.UNKNOWN, state, scope, stack)
        if isinstance(target, (ast.Attribute, ast.Subscript)):
            parts = (target.value, target.slice) if isinstance(target, ast.Subscript) else (target.value,)
            return [failure or Flow(self.escape(current, target, scope, "write to attribute or item")
                                    if value is Atom.TRACKED else current)
                    for current, _, failure in self.values(parts, state, scope, stack)]
        self.unsupported(scope, target, "unsupported assignment target")
        return ()

    def escape(self, state, node, scope, reason):
        if not state.live:
            return state
        self.unsupported(scope, node, f"ownership escapes: {reason}")
        return replace(state.note(node.lineno, reason), live=False)

    def expr(self, node, state, scope, stack):
        if node is None:
            return (Flow(state),)
        self.tick()
        if isinstance(node, ast.Name):
            value = state.lookup(node.id)
            if value is Atom.UNKNOWN and node.id not in scope.locals:
                resolved = self.module.resolve(node, scope, state)
                if resolved in API_SYMBOLS:
                    value = Symbol(resolved)
                elif resolved in STANDARD_STREAMS:
                    value = Atom.OTHER_FILE
            return (Flow(state, value=value),)
        if isinstance(node, ast.Constant):
            return (Flow(state, value=literal(node)),)
        if isinstance(node, ast.Call):
            return self.call(node, state, scope, stack)
        if isinstance(node, ast.NamedExpr):
            outputs = []
            for f in self.expr(node.value, state, scope, stack):
                if f.kind != "next":
                    outputs.append(f)
                else:
                    outputs.extend(replace(g, value=f.value) if g.kind == "next" else g
                                   for g in self.store(node.target, f.value, f.state, scope, stack))
            return outputs
        if isinstance(node, ast.IfExp):
            outputs = []
            for f in self.condition(node.test, state, scope, stack):
                if f.kind == "next":
                    branch = node.body if f.value is Atom.TRUE else node.orelse
                    outputs.extend(self.expr(branch, f.state, scope, stack))
                else:
                    outputs.append(f)
            return outputs
        if isinstance(node, ast.BoolOp):
            return self.boolean_expression(node, state, scope, stack)
        if isinstance(node, ast.UnaryOp) and isinstance(node.op, ast.Not):
            return [replace(f, value=Atom.FALSE if f.value is Atom.TRUE else Atom.TRUE)
                    if f.kind == "next" else f
                    for f in self.condition(node.operand, state, scope, stack)]
        if isinstance(node, ast.Compare):
            return self.compare(node, state, scope, stack)
        if isinstance(node, ast.Attribute):
            resolved = self.module.resolve(node, scope, state)
            outputs = []
            for f in self.expr(node.value, state, scope, stack):
                if f.kind != "next":
                    outputs.append(f)
                    continue
                value = Atom.UNKNOWN
                if resolved in API_SYMBOLS:
                    value = Symbol(resolved)
                elif resolved in STANDARD_STREAMS:
                    value = Atom.OTHER_FILE
                elif f.value is Atom.TRACKED and node.attr == "closed":
                    value = Atom.FALSE if f.state.live else Atom.UNKNOWN
                elif f.value is Atom.TRACKED and node.attr in IO_METHODS | {"close"}:
                    outputs.append(Flow(self.escape(f.state, node, scope, "bound method escapes"),
                                        value=Atom.UNKNOWN))
                    continue
                outputs.append(Flow(f.state, value=value))
            return outputs
        if isinstance(node, (ast.ListComp, ast.SetComp, ast.DictComp, ast.GeneratorExp, ast.Lambda)):
            # A hidden acquisition or capture can change who owns the file.
            if (any(isinstance(child, ast.Call) for child in ast.walk(node))
                    or any(isinstance(child, ast.Name) and state.lookup(child.id) is Atom.TRACKED
                           for child in ast.walk(node))):
                self.unsupported(scope, node, f"unmodeled expression: {type(node).__name__}")
                return ()
            return (Flow(state, value=Atom.UNKNOWN),)
        if isinstance(node, ast.Dict):
            parts = [part for pair in zip(node.keys, node.values) for part in pair if part is not None]
        else:
            parts = [child for child in ast.iter_child_nodes(node) if isinstance(child, ast.expr)]
        outputs = []
        for current, values, failure in self.values(parts, state, scope, stack):
            if failure:
                outputs.append(failure)
                continue
            value = Atom.UNKNOWN
            if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Div) and values[0] is Atom.PATH:
                value = Atom.PATH
            if isinstance(node, ITERABLE_DISPLAYS):
                value = Atom.KEY_ITERABLE if isinstance(node, (ast.Set, ast.Dict)) else Atom.BUILTIN_ITERABLE
                if Atom.TRACKED in values:
                    current = self.escape(current, node, scope, "handle stored in a container")
            outputs.append(Flow(current, value=value))
        return outputs

    def values(self, parts, state, scope, stack):
        group = [(state, (), None)]
        for part in parts:
            next_group = []
            for previous, values, failure in group:
                if failure:
                    next_group.append((previous, values, failure))
                else:
                    for f in self.expr(part, previous, scope, stack):
                        if f.kind == "next":
                            next_group.append((f.state, (*values, f.value), None))
                        else:
                            next_group.append((f.state, values, f))
            group = list(dict.fromkeys(next_group))
        return group

    def choices(self, state, value):
        if value in {Atom.NONE, Atom.FALSE, Atom.FALSY, Atom.NONNONE_FALSE, Atom.EMPTY_TEXT}:
            return ((state, False),)
        if value in {*FILE_VALUES, Atom.PATH, Atom.TRUE, Atom.TRUTHY, Atom.NONEMPTY_TEXT}:
            return ((state, True),)
        if isinstance(value, Guard) and self.options.correlate_guards:
            previous = dict(state.facts).get(value.name)
            if previous is not None:
                return ((state, previous),)
            return ((state.constrain(value, False), False), (state.constrain(value, True), True))
        return ((state, False), (state, True))

    def condition(self, node, state, scope, stack):
        if isinstance(node, ast.Constant):
            return (Flow(state, value=Atom.TRUE if node.value else Atom.FALSE),)
        outputs = []
        for f in self.expr(node, state, scope, stack):
            if f.kind != "next":
                outputs.append(f)
            else:
                outputs.extend(Flow(s, value=Atom.TRUE if truth else Atom.FALSE)
                               for s, truth in self.choices(f.state, f.value))
        return unique(outputs)

    def boolean_expression(self, node, state, scope, stack):
        active = (Flow(state),)
        finished = []
        is_and = isinstance(node.op, ast.And)
        for index, operand in enumerate(node.values):
            successors = []
            for previous in active:
                for f in self.expr(operand, previous.state, scope, stack):
                    if f.kind != "next" or index == len(node.values) - 1:
                        finished.append(f)
                        continue
                    for s, truth in self.choices(f.state, f.value):
                        if truth == is_and:
                            successors.append(Flow(s))
                        else:
                            # Preserve handle identity when a Boolean expression returns an operand.
                            value = f.value
                            if value is Atom.UNKNOWN:
                                value = Atom.TRUTHY if truth else Atom.FALSY
                            finished.append(Flow(s, value=value))
            active = unique(successors)
        return unique(finished)

    def compare(self, node, state, scope, stack):
        active = self.expr(node.left, state, scope, stack)
        finished = []
        for op, right in zip(node.ops, node.comparators):
            passed = []
            for left in active:
                if left.kind != "next":
                    finished.append(left)
                    continue
                for f in self.expr(right, left.state, scope, stack):
                    if f.kind != "next":
                        finished.append(f)
                        continue
                    for state_, truth in self.comparison(f.state, left.value, op, f.value):
                        updated = replace(f, state=state_)
                        if truth:
                            passed.append(updated)
                        else:
                            finished.append(Flow(state_, value=Atom.FALSE))
            active = unique(passed)
        return unique((*finished, *(Flow(f.state, value=Atom.TRUE) for f in active)))

    def comparison(self, state, left, op, right):
        identity = isinstance(op, (ast.Is, ast.IsNot))
        equality = isinstance(op, (ast.Eq, ast.NotEq))
        negate = isinstance(op, (ast.IsNot, ast.NotEq))
        if identity and Atom.NONE in (left, right):
            if not any(v in (Atom.UNKNOWN, Atom.FALSY) for v in (left, right)):
                return ((state, (left is right) != negate),)
        if identity and Atom.TRACKED in (left, right) and left in FILE_VALUES and right in FILE_VALUES:
            return ((state, (left is right) != negate),)
        bool_values = (Atom.TRUE, Atom.FALSE)
        if (identity or equality) and (left in bool_values or right in bool_values):
            boolean, compared = (left, right) if left in bool_values else (right, left)
            if isinstance(compared, Guard) or compared in bool_values:
                return tuple((s, ((boolean is Atom.TRUE) == truth) != negate)
                             for s, truth in self.choices(state, compared))
        return ((state, False), (state, True))

    def call(self, node, state, scope, stack):
        target = self.module.resolve(node.func, scope, state)
        receiver = isinstance(node.func, ast.Attribute)
        if receiver:
            heads = self.expr(node.func.value, state, scope, stack)
            method = node.func.attr
        else:
            heads = self.expr(node.func, state, scope, stack)
            method = None
        parts = [*node.args, *(kw.value for kw in node.keywords)]
        outputs = []
        for head in heads:
            if head.kind != "next":
                outputs.append(head)
                continue
            resolved = head.value.name if not receiver and isinstance(head.value, Symbol) else target
            for current, values, failure in self.values(parts, head.state, scope, stack):
                if failure:
                    outputs.append(failure)
                else:
                    outputs.extend(self.invoke(node, current, head.value, method, resolved,
                                               values, scope, stack))
        return unique(outputs)

    def invoke(self, node, state, receiver, method, target, values, scope, stack):
        line = node.lineno
        if target in OPENERS or (receiver is Atom.PATH and method == "open"):
            site = Site(scope.name, line, node.col_offset + 1)
            self.sites.add(site)
            outputs = [Flow(state, value=Atom.OTHER_FILE)]
            if state.site is None:
                focus = replace(state.note(line, f"acquire handle at column {site.column}"),
                                site=site, live=True)
                outputs.append(Flow(focus, value=Atom.TRACKED))
            return self.may_raise(outputs, state, node, "io", "open may fail")
        if target in PATH_TYPES:
            return self.may_raise([Flow(state, value=Atom.PATH)], state, node, "?",
                                  "Path construction may fail")
        if receiver in FILE_VALUES and method == "close":
            return self.close(state, receiver, node, "close called")
        if receiver in FILE_VALUES and method in IO_METHODS:
            return self.may_raise([Flow(state, value=Atom.UNKNOWN)], state, node, "io",
                                  f"{method} may fail")
        if target == "builtins.range":
            return self.range_call(node, state)
        if exception_type(target) is not None:
            return (Flow(state, value=Atom.UNKNOWN),)

        helper = self.module.helper(node.func, scope)
        if helper and self.options.helper_summaries:
            can_bind = (not any(isinstance(arg, ast.Starred) for arg in node.args)
                        and all(kw.arg is not None for kw in node.keywords))
            positional = values[:len(node.args)]
            keywords = tuple(zip((kw.arg for kw in node.keywords), values[len(node.args):]))
            env = bind_call(helper, positional, keywords) if can_bind else None
            supported = not isinstance(helper.node, ast.AsyncFunctionDef) and not helper.bindings.suspends
            if supported and env is not None and helper.node.lineno not in stack and len(stack) < 16:
                summary = self.apply_summary(helper, state, env, stack, line)
                if summary is not None:
                    return summary
                self.unsupported(scope, node, f"call summary budget exhausted for {helper.name}")
            else:
                self.unsupported(scope, node, "call summary unavailable (signature, recursion or depth)")

        updated = state
        if (Atom.TRACKED in values or receiver is Atom.TRACKED) and target not in BORROWERS:
            updated = self.escape(state, node, scope, "handle passed to an opaque call")
        return self.may_raise([Flow(updated, value=Atom.UNKNOWN)], state, node, "?",
                              "opaque call may raise")

    def range_call(self, node, state):
        try:
            exact = literal_range(node)
        except (TypeError, ValueError) as exc:
            return self.may_raise((), state, node, type(exc).__name__, str(exc))
        output = (Flow(state, value=Atom.BUILTIN_ITERABLE),)
        if exact is not None:
            return output
        return self.may_raise(output, state, node, "?", "range argument conversion may raise")

    def apply_summary(self, helper, state, env, stack, line):
        entry = State(env, state.facts, state.site, state.live, state.active_error)
        key = (helper.node.lineno, entry, stack)
        if key not in self.summaries:
            self.summaries[key] = self.compute_summary(helper, entry, (*stack, helper.node.lineno))
        summary = self.summaries[key]
        if summary is None:
            return None
        outputs = []
        for outcome in summary:
            caller = state.note(line, f"call {helper.name}")
            caller = replace(caller, facts=outcome.state.facts, site=outcome.state.site,
                             live=outcome.state.live,
                             trace=extend_trace(caller.trace, outcome.state.trace))
            if outcome.kind == "return":
                outputs.append(Flow(caller, value=outcome.value))
            elif outcome.kind == "raise":
                caller = caller.note(line, f"{helper.name} raises into caller")
                outputs.append(Flow(caller, "raise", error=outcome.error, line=line))
        return outputs

    def compute_summary(self, helper, entry, stack):
        outer = self.summary_deadline
        deadline = self.states + self.options.summary_limit
        if outer is not None and outer <= deadline:
            # A nested call cannot consume more than the enclosing budget.
            return self.solve_scope(helper, entry, stack)
        self.summary_deadline = deadline
        try:
            return self.solve_scope(helper, entry, stack)
        except SummaryLimit as exc:
            if exc.deadline != deadline:
                raise
            return None
        finally:
            self.summary_deadline = outer

    def may_raise(self, outputs, state, node, error, description):
        if self.options.implicit_exceptions:
            return (*outputs, raised(state, error, node.lineno, description))
        return outputs

    def close(self, state, receiver, node, description):
        if receiver is Atom.TRACKED and state.live:
            state = replace(state.note(node.lineno, description), live=False)
        return self.may_raise([Flow(state)], state, node, "io", "close may raise after release")

    def handler_match(self, typ, error, state, scope):
        if typ is None:
            return True, False
        parts = typ.elts if isinstance(typ, ast.Tuple) else (typ,)
        matches = [exception_type(self.module.resolve(node, scope, state)) for node in parts]
        if BaseException in matches:
            return True, False
        if error == "?":
            return True, True
        if error == NEXT_ERROR:
            # StopIteration from next() exhausts the loop instead of taking an exception edge.
            return any(cls is None or not issubclass(cls, StopIteration) for cls in matches), True
        if error == "io":
            definite = any(cls and issubclass(OSError, cls) for cls in matches)
            possible = any(cls is None or issubclass(cls, OSError) for cls in matches)
            return definite or possible, not definite
        actual = getattr(builtins, error)
        definite = any(cls and issubclass(actual, cls) for cls in matches)
        return definite or None in matches, not definite

    def try_block(self, node, state, scope, stack):
        pending = []
        for f in self.block(node.body, (Flow(state),), scope, stack):
            if f.kind == "next":
                pending.extend(self.block(node.orelse, (f,), scope, stack))
            elif f.kind == "raise":
                pending.extend(self.handle(node.handlers, f, scope, stack))
            else:
                pending.append(f)
        return unique(g for f in unique(pending) for g in self.finally_block(
            node, f, scope, stack))

    def handle(self, handlers, pending, scope, stack):
        outputs = []
        for handler in handlers:
            hits, misses = self.handler_match(handler.type, pending.error, pending.state, scope)
            if hits:
                state = replace(pending.state, active_error=pending.error)
                state = state.note(handler.lineno, "enter except handler")
                if handler.name:
                    state = state.bind(handler.name, Atom.UNKNOWN)
                for caught in self.block(handler.body, (Flow(state),), scope, stack):
                    current = replace(caught.state, active_error=pending.state.active_error)
                    if handler.name:
                        current = current.bind(handler.name, Atom.UNKNOWN)
                    outputs.append(replace(caught, state=current))
            if not misses:
                return outputs
        return (*outputs, pending)

    def finally_block(self, node, pending, scope, stack):
        if not node.finalbody:
            return (pending,)
        state = pending.state.note(node.finalbody[0].lineno, f"finally runs during {pending.kind}")
        if pending.kind == "raise":
            state = replace(state, active_error=pending.error)
        outputs = []
        for f in self.block(node.finalbody, (Flow(state),), scope, stack):
            current = replace(f.state, active_error=pending.state.active_error)
            resumed = pending if f.kind == "next" else f
            outputs.append(replace(resumed, state=current))
        return outputs

    def with_items(self, items, body, state, scope, stack):
        if not items:
            return self.block(body, (Flow(state),), scope, stack)
        item = items[0]
        location = item.context_expr
        outputs = []
        for f in self.expr(location, state, scope, stack):
            if f.kind != "next":
                outputs.append(f)
                continue
            is_file = f.value in FILE_VALUES
            if not is_file and self.options.implicit_exceptions:
                outputs.append(raised(f.state, "?", location.lineno, "context entry may fail"))
            value = f.value if is_file else Atom.UNKNOWN
            bound = (Flow(f.state),)
            if item.optional_vars is not None:
                bound = self.store(item.optional_vars, value, f.state, scope, stack)
            for g in bound:
                pending = (g,) if g.kind != "next" else self.with_items(
                    items[1:], body, g.state, scope, stack)
                for exit_ in pending:
                    outputs.extend(self.with_exit(exit_, f.value, location))
        return unique(outputs)

    def with_exit(self, pending, manager, node):
        if manager in FILE_VALUES:
            return tuple(replace(pending, state=f.state) if f.kind == "next" else f
                         for f in self.close(pending.state, manager, node, "with releases handle"))
        outputs = [pending]
        if pending.kind == "raise":
            outputs.append(Flow(pending.state.note(node.lineno, "opaque context may suppress error")))
        return self.may_raise(outputs, pending.state, node, "?", "context exit may raise")

    def literal_iterations(self, node, scope, state):
        if (isinstance(node, (ast.List, ast.Tuple)) and len(node.elts) <= 16
                and all(isinstance(e, ast.Constant) for e in node.elts)):
            return tuple(literal(e) for e in node.elts)
        if (isinstance(node, ast.Call)
                and self.module.resolve(node.func, scope, state) == "builtins.range"):
            try:
                exact = literal_range(node)
                size = len(exact) if exact is not None else 17
            except (TypeError, ValueError, OverflowError):
                return None
            if size <= 16:
                return (Atom.UNKNOWN,) * size
        return None

    def for_start(self, node, state, scope, stack):
        items = self.literal_iterations(node.iter, scope, state)
        work, failures = deque(), []
        for flow in self.expr(node.iter, state, scope, stack):
            if flow.kind != "next":
                failures.append(flow)
                continue
            if flow.value in NON_ITERABLE:
                failures.extend(self.may_raise((), flow.state, node, "TypeError",
                                               "iter() called on a non-iterable"))
                continue
            next_error = None
            if flow.value in FILE_VALUES:
                next_error = "io"
            elif flow.value is Atom.KEY_ITERABLE:
                if not isinstance(node.iter, (ast.Dict, ast.Set)):
                    next_error = "RuntimeError"
            elif flow.value not in BUILTIN_ITERABLES:
                next_error = NEXT_ERROR
                failures.extend(self.may_raise((), flow.state, node, "?", "iter() may raise"))
            work.append((flow.state, 0, next_error))
        return items, work, failures

    def loop(self, node, state, scope, stack):
        to_else = []
        if isinstance(node, ast.For):
            items, work, outputs = self.for_start(node, state, scope, stack)
        else:
            items = None
            work, outputs = deque([(state, 0, None)]), []
        seen = set()
        while work:
            current, index, next_error = work.popleft()
            key = (current, index, next_error)
            if key in seen:
                continue
            seen.add(key)
            self.tick()
            if isinstance(node, ast.While):
                entries = []
                for f in self.condition(node.test, current, scope, stack):
                    if f.kind != "next":
                        outputs.append(f)
                    elif f.value is Atom.FALSE:
                        to_else.append(Flow(f.state.note(node.lineno, "while condition is False")))
                    else:
                        entries.append(Flow(f.state.note(node.lineno, "while condition is True")))
            else:
                if items is None or index == len(items):
                    to_else.append(Flow(current.note(node.lineno, "iterator can finish")))
                if items is not None and index == len(items):
                    continue
                if next_error is not None:
                    outputs.extend(self.may_raise((), current, node, next_error, "next() may raise"))
                value = items[index] if items is not None else Atom.UNKNOWN
                current = current.note(node.lineno, "enter for iteration")
                entries = self.store(node.target, value, current, scope, stack)
            for f in self.block(node.body, unique(entries), scope, stack):
                if f.kind in {"next", "continue"}:
                    following = index + 1 if items is not None else 0
                    work.append((f.state, following, next_error))
                elif f.kind == "break":
                    outputs.append(Flow(f.state))
                else:
                    outputs.append(f)
        outputs.extend(self.block(node.orelse, unique(to_else), scope, stack))
        return unique(outputs)


def analyze(source: str | bytes, filename: str = "<input>", options: Options | None = None) -> Result:
    """Analyze functions and methods in one Python module without executing it."""
    options = options or Options()
    if options.state_limit < 1 or options.summary_limit < 1:
        raise ValueError("state_limit and summary_limit must be positive")
    tree = ast.parse(source, filename=filename)
    # ast.parse accepts some invalid control transfers, including module-level return.
    compile(tree, filename, "exec", dont_inherit=True)
    return Analyzer(tree, options).run()
