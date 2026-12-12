"""Ownership transfer semantics and structured control-flow fixed points."""

import ast
import builtins
from collections import deque
from collections.abc import Iterable, Sequence
from dataclasses import replace

from .expressions import Expressions
from .frontend import (
    Module,
    Scope,
    bind_call,
    key_loop_may_mutate,
    literal,
    literal_range,
    truth_only_parameters,
)
from .model import (
    Atom,
    BoundMethod,
    CallStack,
    ClosingContext,
    Coverage,
    Finding,
    Flow,
    Guard,
    Options,
    Resource,
    ResourceKind,
    Result,
    Site,
    State,
    Symbol,
    Value,
    extend_trace,
    owns_focus,
    unique,
)
from .protocols import (
    ACQUISITIONS,
    BORROWERS,
    DEFERRED_FACTORIES,
    PATH_TYPES,
    SOCKET_FACTORIES,
    SOCKET_TYPES,
    SQLITE_ERRORS,
    borrowed_method,
    operation_errors,
    resource_factory,
)

BUILTIN_ITERABLES = {Atom.BUILTIN_ITERABLE, Atom.EMPTY_TEXT, Atom.NONEMPTY_TEXT}
NON_ITERABLE = {Atom.NONE, Atom.TRUE, Atom.FALSE, Atom.PATH, Atom.SOCKET}
NEXT_ERROR = "iterator"
SummaryKey = tuple[int, State, CallStack]
LoopEntry = tuple[State, int, tuple[str, ...]]


def raised(state: State, error: str, line: int, description: str) -> Flow:
    return Flow(state.note(line, description), "raise", error=error, line=line)


def exception_type(name: str | None) -> type[BaseException] | None:
    if name is None or not name.startswith("builtins."):
        return None
    cls = getattr(builtins, name.rsplit(".", 1)[1], None)
    if isinstance(cls, type) and issubclass(cls, BaseException):
        return cls
    return None


class StateLimit(Exception):
    pass


class SummaryLimit(Exception):
    def __init__(self, deadline: int) -> None:
        self.deadline = deadline


class Analyzer:
    """Solve ownership data flow for one module under a shared state budget."""

    def __init__(self, tree: ast.Module, options: Options) -> None:
        self.module = Module(tree)
        self.options = options
        self.expressions = Expressions(self)
        self.states = 0
        self.coverage: set[Coverage] = set()
        self.sites: set[Site] = set()
        self.findings: dict[tuple[Site, str, str], Finding] = {}
        self.summaries: dict[SummaryKey, tuple[Flow, ...] | None] = {}
        self.summary_deadline: int | None = None

    def run(self) -> Result:
        """Scan resource-bearing entry scopes and expose out-of-scope module acquisitions."""
        truncated = False
        for node, target in self.module.module_acquisitions(ACQUISITIONS):
            self.coverage.add(
                Coverage(
                    "<module>",
                    node.lineno,
                    f"module-level acquisition outside function lifetime: {target}",
                )
            )
        roots = self.module.acquisition_roots(ACQUISITIONS)
        for scope in self.module.scopes:
            node = scope.node
            if node.lineno not in roots:
                continue
            if isinstance(node, ast.AsyncFunctionDef) or (
                scope.bindings.suspends and not self.module.is_context_generator(node)
            ):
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
            env: dict[str, Value] = {}
            for arg in arguments:
                annotation = self.module.annotation_name(arg.annotation)
                if annotation == "builtins.bool":
                    env[arg.arg] = Guard(f"{scope.name}@{node.lineno}:{arg.arg}")
                elif arg.arg in inferred:
                    env[arg.arg] = Guard(f"{scope.name}@{node.lineno}:{arg.arg}")
                    self.unsupported(
                        scope,
                        arg,
                        f"assumes stable truthiness for unannotated parameter {arg.arg!r}",
                    )
                elif annotation in PATH_TYPES:
                    env[arg.arg] = Atom.PATH
                elif annotation in SOCKET_TYPES:
                    env[arg.arg] = Atom.SOCKET
            try:
                self.solve_scope(scope, State(env=tuple(sorted(env.items()))), (node.lineno,))
            except StateLimit:
                self.unsupported(scope, node, "file state budget exhausted")
                truncated = True
                break
        return Result(
            tuple(self.findings[key] for key in sorted(self.findings)),
            tuple(sorted(self.coverage)),
            tuple(sorted(self.sites)),
            self.states,
            sum(summary is not None for summary in self.summaries.values()),
            truncated,
        )

    def tick(self) -> None:
        if self.states >= self.options.state_limit:
            raise StateLimit
        if self.summary_deadline is not None and self.states >= self.summary_deadline:
            raise SummaryLimit(self.summary_deadline)
        self.states += 1

    def unsupported(self, scope: Scope, node: ast.AST, reason: str) -> None:
        self.coverage.add(Coverage(scope.name, node.lineno, reason))

    def solve_scope(self, scope: Scope, start: State, stack: CallStack) -> tuple[Flow, ...]:
        """Report live local obligations at exits and propagate transferred objects."""
        end = scope.node.end_lineno or scope.node.lineno
        exits = []
        for flow in self.block(scope.node.body, (Flow(start),), scope, stack):
            state = flow.state
            if flow.kind == "next":
                flow = Flow(state, "return", line=end)
                exit_kind = "fallthrough"
            else:
                exit_kind = flow.kind
            if state.live and state.site is not None and state.site != start.site:
                if flow.kind == "return" and owns_focus(flow.value):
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

    def block(
        self, body: Sequence[ast.stmt], inputs: tuple[Flow, ...], scope: Scope, stack: CallStack
    ) -> tuple[Flow, ...]:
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

    def statement(
        self, node: ast.stmt, state: State, scope: Scope, stack: CallStack
    ) -> Iterable[Flow]:
        """Dispatch structured statement transfers."""
        match node:
            case ast.Expr(value=ast.Yield() as suspension):
                return self.context_yield(suspension, state, scope, stack)
            case ast.Expr(value=value):
                return self.discard(self.expressions.evaluate(value, state, scope, stack))
            case ast.Assign() | ast.AnnAssign() | ast.AugAssign():
                return self.assignment(node, state, scope, stack)
            case ast.If():
                return self.branch(node, state, scope, stack)
            case ast.Return(value=value):
                return [
                    replace(f, kind="return", line=node.lineno) if f.kind == "next" else f
                    for f in self.expressions.evaluate(value, state, scope, stack)
                ]
            case ast.Raise():
                return self.raise_statement(node, state, scope, stack)
            case ast.Assert():
                return self.assert_statement(node, state, scope, stack)
            case ast.Try():
                return self.try_block(node, state, scope, stack)
            case ast.With():
                return self.with_items(node.items, node.body, state, scope, stack)
            case ast.While() | ast.For():
                return self.loop(node, state, scope, stack)
            case ast.Break() | ast.Continue():
                kind = "break" if isinstance(node, ast.Break) else "continue"
                return (Flow(state.note(node.lineno, kind), kind, line=node.lineno),)
            case ast.Delete(targets=targets):
                outputs = (Flow(state),)
                for target in targets:
                    outputs = tuple(
                        f
                        for previous in outputs
                        for f in (
                            self.store(target, Atom.UNKNOWN, previous.state, scope, stack)
                            if previous.kind == "next"
                            else (previous,)
                        )
                    )
                return outputs
            case ast.Import() | ast.ImportFrom():
                return (Flow(self.import_bindings(node, state)),)
            case ast.FunctionDef() if not (
                node.decorator_list or node.args.defaults or any(node.args.kw_defaults)
            ):
                self.unsupported(scope, node, "nested FunctionDef treated as opaque")
                return (Flow(state.bind(node.name, Atom.UNKNOWN)),)
            case ast.Pass() | ast.Global() | ast.Nonlocal():
                return (Flow(state),)
            case _:
                self.unsupported(scope, node, f"unsupported statement: {type(node).__name__}")
                return ()

    def context_yield(
        self, node: ast.Yield, state: State, scope: Scope, stack: CallStack
    ) -> tuple[Flow, ...]:
        """The client borrows yielded handles. Resume normally or throw into the generator."""
        value = node.value
        if isinstance(value, ast.Tuple):
            parts = value.elts
        else:
            parts = [] if value is None else [value]
        outputs = []
        for current, _, failure in self.expressions.values(parts, state, scope, stack):
            if failure:
                outputs.append(failure)
            else:
                resumed = current.note(node.lineno, "context body returns")
                outputs.extend(
                    self.may_raise(
                        (Flow(resumed),), current, node, "?", "context body may raise at yield"
                    )
                )
        return unique(outputs)

    def branch(self, node: ast.If, state: State, scope: Scope, stack: CallStack) -> list[Flow]:
        outputs = []
        for result in self.expressions.condition(node.test, state, scope, stack):
            if result.kind != "next":
                outputs.append(result)
                continue
            truth = result.value is Atom.TRUE
            suite = node.body if truth else node.orelse
            traced = result.state.note(node.lineno, f"if condition is {truth}")
            outputs.extend(self.block(suite, (Flow(traced),), scope, stack))
        return outputs

    def raise_statement(
        self, node: ast.Raise, state: State, scope: Scope, stack: CallStack
    ) -> list[Flow]:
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
        return [
            failure if failure else raised(current, error, node.lineno, f"raise {error}")
            for current, _, failure in self.expressions.values(parts, state, scope, stack)
        ]

    def assert_statement(
        self, node: ast.Assert, state: State, scope: Scope, stack: CallStack
    ) -> list[Flow]:
        outputs = []
        for f in self.expressions.condition(node.test, state, scope, stack):
            if f.kind != "next":
                outputs.append(f)
            elif f.value is Atom.TRUE:
                outputs.append(Flow(f.state))
            else:
                outputs.extend(
                    g
                    if g.kind != "next"
                    else raised(g.state, "AssertionError", node.lineno, "assertion fails")
                    for g in self.expressions.evaluate(node.msg, f.state, scope, stack)
                )
        return outputs

    @staticmethod
    def import_bindings(node: ast.Import | ast.ImportFrom, state: State) -> State:
        for item in node.names:
            name = item.asname or item.name.split(".")[0]
            if isinstance(node, ast.Import):
                target = item.name if item.asname else name
            elif node.module and node.level == 0:
                target = f"{node.module}.{item.name}"
            else:
                target = None
            state = state.bind(name, Symbol(target) if target else Atom.UNKNOWN)
        return state

    @staticmethod
    def discard(flows: Iterable[Flow]) -> tuple[Flow, ...]:
        return tuple(Flow(f.state) if f.kind == "next" else f for f in flows)

    def assignment(
        self,
        node: ast.Assign | ast.AnnAssign | ast.AugAssign,
        state: State,
        scope: Scope,
        stack: CallStack,
    ) -> Iterable[Flow]:
        if node.value is None:
            return (Flow(state),)
        targets = node.targets if isinstance(node, ast.Assign) else (node.target,)
        if isinstance(node, ast.AugAssign):
            outputs = []
            for current, _, failure in self.expressions.values(
                (node.target, node.value), state, scope, stack
            ):
                if failure:
                    outputs.append(failure)
                else:
                    outputs.extend(self.store(node.target, Atom.UNKNOWN, current, scope, stack))
            return outputs
        outputs = []
        for f in self.expressions.evaluate(node.value, state, scope, stack):
            if f.kind != "next":
                outputs.append(f)
                continue
            states = (Flow(f.state),)
            for target in targets:
                states = tuple(
                    g
                    for previous in states
                    for g in (
                        self.store(target, f.value, previous.state, scope, stack)
                        if previous.kind == "next"
                        else (previous,)
                    )
                )
            outputs.extend(states)
        return outputs

    def store(
        self, target: ast.expr, value: Value, state: State, scope: Scope, stack: CallStack
    ) -> Iterable[Flow]:
        """Update a scalar alias or expose an ownership escape."""
        if isinstance(target, ast.Name):
            if target.id in scope.bindings.external and owns_focus(value):
                state = self.escape(state, target, scope, "write to nonlocal or global name")
            elif state.live and owns_focus(state.lookup(target.id)) and not owns_focus(value):
                state = state.note(
                    target.lineno, f"rebind {target.id}, which referred to the handle"
                )
            return (Flow(state.bind(target.id, value)),)
        if isinstance(target, (ast.Tuple, ast.List)):
            outputs = (Flow(state),)
            for child in target.elts:
                outputs = tuple(
                    g
                    for f in outputs
                    for g in (
                        self.store(child, Atom.UNKNOWN, f.state, scope, stack)
                        if f.kind == "next"
                        else (f,)
                    )
                )
            return outputs
        if isinstance(target, ast.Starred):
            return self.store(target.value, Atom.UNKNOWN, state, scope, stack)
        if isinstance(target, (ast.Attribute, ast.Subscript)):
            parts = (
                (target.value, target.slice)
                if isinstance(target, ast.Subscript)
                else (target.value,)
            )
            return [
                failure
                or Flow(
                    self.escape(current, target, scope, "write to attribute or item")
                    if owns_focus(value)
                    else current
                )
                for current, _, failure in self.expressions.values(parts, state, scope, stack)
            ]
        self.unsupported(scope, target, "unsupported assignment target")
        return ()

    def escape(self, state: State, node: ast.AST, scope: Scope, reason: str) -> State:
        if not state.live:
            return state
        self.unsupported(scope, node, f"ownership escapes: {reason}")
        return replace(state.note(node.lineno, reason), live=False)

    def call(
        self, node: ast.Call, state: State, scope: Scope, stack: CallStack
    ) -> tuple[Flow, ...]:
        """Evaluate the callable and operands before applying effects."""
        target = self.module.resolve(node.func, scope, state)
        receiver = isinstance(node.func, ast.Attribute)
        if receiver:
            heads = self.expressions.evaluate(node.func.value, state, scope, stack)
            method = node.func.attr
        else:
            heads = self.expressions.evaluate(node.func, state, scope, stack)
            method = None
        parts = [*node.args, *(kw.value for kw in node.keywords)]
        outputs = []
        for head in heads:
            if head.kind != "next":
                outputs.append(head)
                continue
            resolved = (
                head.value.name if not receiver and isinstance(head.value, Symbol) else target
            )
            actual_receiver = head.value
            actual_method = method
            if not receiver and isinstance(head.value, BoundMethod):
                actual_receiver = head.value.receiver
                actual_method = head.value.name
            for current, values, failure in self.expressions.values(
                parts, head.state, scope, stack
            ):
                if failure:
                    outputs.append(failure)
                else:
                    outputs.extend(
                        self.invoke(
                            node,
                            current,
                            actual_receiver,
                            actual_method,
                            resolved,
                            values,
                            scope,
                            stack,
                        )
                    )
        return unique(outputs)

    def invoke(
        self,
        node: ast.Call,
        state: State,
        receiver: Value,
        method: str | None,
        target: str | None,
        values: tuple[Value, ...],
        scope: Scope,
        stack: CallStack,
    ) -> Iterable[Flow]:
        line = node.lineno
        factory = resource_factory(target, receiver, method)
        if factory is not None:
            spec, offset = factory
            return self.acquire(node, scope, state, spec.handle(node, offset))
        if target in DEFERRED_FACTORIES:
            self.unsupported(
                scope, node, f"unmodeled acquisition: {target} ({DEFERRED_FACTORIES[target]})"
            )
        elif method == "makefile":
            self.unsupported(scope, node, "makefile receiver is not resolved to a socket")
        elif method == "open" and target is None:
            self.unsupported(scope, node, "open receiver is unresolved")

        if target in PATH_TYPES:
            return self.may_raise(
                [Flow(state, value=Atom.PATH)], state, node, "?", "Path construction may fail"
            )
        if target in SOCKET_FACTORIES:
            self.unsupported(scope, node, "socket ownership is outside the stream protocol")
            return self.may_raise(
                [Flow(state, value=Atom.SOCKET)], state, node, "io", "socket construction may fail"
            )
        if (
            target == "contextlib.closing"
            and len(values) == 1
            and isinstance(values[0], Resource)
            and len(node.args) == 1
            and not isinstance(node.args[0], ast.Starred)
        ):
            return (Flow(state, value=ClosingContext(values[0])),)

        if isinstance(receiver, Resource) and method is not None:
            if method == "close":
                if any(not isinstance(arg, ast.Starred) for arg in node.args) or any(
                    kw.arg is not None for kw in node.keywords
                ):
                    return self.may_raise((), state, node, "TypeError", "close takes no arguments")
                released = self.close(state, receiver, node, "close called")
                if node.args or node.keywords:
                    return self.may_raise(
                        released, state, node, "TypeError", "close argument expansion may fail"
                    )
                return released
            if borrowed_method(receiver, method):
                if receiver.kind is ResourceKind.ARCHIVE and method == "extractfile":
                    self.unsupported(
                        scope, node, "archive member stream ownership is outside the protocol"
                    )
                return self.may_raise(
                    (Flow(state, value=Atom.UNKNOWN),),
                    state,
                    node,
                    operation_errors(receiver, method),
                    f"{method} may fail",
                )
        if target == "builtins.range":
            return self.range_call(node, state)
        if exception_type(target) is not None:
            return (Flow(state, value=Atom.UNKNOWN),)

        helper = self.module.helper(node.func, scope)
        if helper and self.options.helper_summaries:
            can_bind = not any(isinstance(arg, ast.Starred) for arg in node.args) and all(
                kw.arg is not None for kw in node.keywords
            )
            positional = values[: len(node.args)]
            keywords = tuple(zip((kw.arg for kw in node.keywords), values[len(node.args) :]))
            env = bind_call(helper, positional, keywords) if can_bind else None
            supported = (
                not isinstance(helper.node, ast.AsyncFunctionDef) and not helper.bindings.suspends
            )
            if (
                supported
                and env is not None
                and helper.node.lineno not in stack
                and len(stack) < 16
            ):
                summary = self.apply_summary(helper, state, env, stack, line)
                if summary is not None:
                    return summary
                self.unsupported(scope, node, f"call summary budget exhausted for {helper.name}")
            else:
                self.unsupported(
                    scope, node, "call summary unavailable (signature, recursion or depth)"
                )

        updated = state
        if (any(map(owns_focus, values)) or owns_focus(receiver)) and target not in BORROWERS:
            updated = self.escape(state, node, scope, "handle passed to an opaque call")
        return self.may_raise(
            [Flow(updated, value=Atom.UNKNOWN)], state, node, "?", "opaque call may raise"
        )

    def acquire(
        self, node: ast.Call, scope: Scope, state: State, resource: Resource
    ) -> tuple[Flow, ...]:
        """Choose this object as the focus or leave the focus available for a later site."""
        site = Site(scope.name, node.lineno, node.col_offset + 1)
        self.sites.add(site)
        outputs = [Flow(state, value=resource)]
        if state.site is None:
            focus = replace(
                state.note(node.lineno, f"acquire handle at column {site.column}"),
                site=site,
                live=True,
            )
            outputs.append(Flow(focus, value=replace(resource, selected=True)))
        return self.may_raise(outputs, state, node, resource.error, "open may fail")

    def range_call(self, node: ast.Call, state: State) -> tuple[Flow, ...]:
        try:
            exact = literal_range(node)
        except (TypeError, ValueError) as exc:
            return self.may_raise((), state, node, type(exc).__name__, str(exc))
        output = (Flow(state, value=Atom.BUILTIN_ITERABLE),)
        if exact is not None:
            return output
        return self.may_raise(output, state, node, "?", "range argument conversion may raise")

    def apply_summary(
        self,
        helper: Scope,
        state: State,
        env: tuple[tuple[str, Value], ...],
        stack: CallStack,
        line: int,
    ) -> list[Flow] | None:
        """Memoize the callee's exit relation and restore the caller's local frame."""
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
            caller = replace(
                caller,
                facts=outcome.state.facts,
                site=outcome.state.site,
                live=outcome.state.live,
                trace=extend_trace(caller.trace, outcome.state.trace),
            )
            if outcome.kind == "return":
                outputs.append(Flow(caller, value=outcome.value))
            elif outcome.kind == "raise":
                caller = caller.note(line, f"{helper.name} raises into caller")
                outputs.append(Flow(caller, "raise", error=outcome.error, line=line))
        return outputs

    def compute_summary(
        self, helper: Scope, entry: State, stack: CallStack
    ) -> tuple[Flow, ...] | None:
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

    def may_raise(
        self,
        outputs: Iterable[Flow],
        state: State,
        node: ast.AST,
        error: str | tuple[str, ...],
        description: str,
    ) -> tuple[Flow, ...]:
        if not self.options.implicit_exceptions:
            return tuple(outputs)
        kinds = (error,) if isinstance(error, str) else error
        return (
            *outputs,
            *(
                raised(
                    state,
                    kind,
                    node.lineno,
                    f"{description} ({kind})" if kind.startswith("Unicode") else description,
                )
                for kind in kinds
            ),
        )

    def close(
        self, state: State, receiver: Resource, node: ast.AST, description: str
    ) -> tuple[Flow, ...]:
        if receiver.selected and state.live:
            state = replace(state.note(node.lineno, description), live=False)
        return self.may_raise(
            [Flow(state)], state, node, receiver.error, "close may raise after release"
        )

    def handler_match(
        self, typ: ast.expr | None, error: str, state: State, scope: Scope
    ) -> tuple[bool, bool]:
        """Return whether taking and skipping this handler are each possible."""
        if typ is None:
            return True, False
        parts = typ.elts if isinstance(typ, ast.Tuple) else (typ,)
        names = [self.module.resolve(node, scope, state) for node in parts]
        matches = [exception_type(name) for name in names]
        if BaseException in matches:
            return True, False
        if error == "?":
            return True, True
        if error == NEXT_ERROR:
            # StopIteration from next() exhausts the loop instead of taking an exception edge.
            return any(cls is None or not issubclass(cls, StopIteration) for cls in matches), True
        if error == "sqlite":
            definite = Exception in matches or any(
                name in {"sqlite3.Error", "sqlite3.dbapi2.Error"} for name in names
            )
            possible = any(
                cls is None
                and (
                    name is None
                    or not name.startswith("builtins.")
                    or name.rsplit(".", 1)[1] in SQLITE_ERRORS
                )
                for cls, name in zip(matches, names)
            )
            return definite or possible, not definite
        if error == "io":
            definite = any(cls and issubclass(OSError, cls) for cls in matches)
            possible = any(cls is None or issubclass(cls, OSError) for cls in matches)
            return definite or possible, not definite
        actual = getattr(builtins, error)
        definite = any(cls and issubclass(actual, cls) for cls in matches)
        return definite or None in matches, not definite

    def try_block(
        self, node: ast.Try, state: State, scope: Scope, stack: CallStack
    ) -> tuple[Flow, ...]:
        pending = []
        for f in self.block(node.body, (Flow(state),), scope, stack):
            if f.kind == "next":
                pending.extend(self.block(node.orelse, (f,), scope, stack))
            elif f.kind == "raise":
                pending.extend(self.handle(node.handlers, f, scope, stack))
            else:
                pending.append(f)
        return unique(g for f in unique(pending) for g in self.finally_block(node, f, scope, stack))

    def handle(
        self, handlers: Sequence[ast.ExceptHandler], pending: Flow, scope: Scope, stack: CallStack
    ) -> Iterable[Flow]:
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

    def finally_block(
        self, node: ast.Try, pending: Flow, scope: Scope, stack: CallStack
    ) -> Iterable[Flow]:
        """A normally finishing cleanup resumes the pending control transfer."""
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

    def with_items(
        self,
        items: Sequence[ast.withitem],
        body: Sequence[ast.stmt],
        state: State,
        scope: Scope,
        stack: CallStack,
    ) -> tuple[Flow, ...]:
        """Enter managers left to right and unwind successful entries in reverse."""
        if not items:
            return self.block(body, (Flow(state),), scope, stack)
        item = items[0]
        location = item.context_expr
        outputs = []
        for f in self.expressions.evaluate(location, state, scope, stack):
            if f.kind != "next":
                outputs.append(f)
                continue
            manager = f.value
            resource = manager.resource if isinstance(manager, ClosingContext) else manager
            if not isinstance(resource, Resource) and self.options.implicit_exceptions:
                outputs.append(raised(f.state, "?", location.lineno, "context entry may fail"))
            value = resource if isinstance(resource, Resource) else Atom.UNKNOWN
            bound = (Flow(f.state),)
            if item.optional_vars is not None:
                bound = self.store(item.optional_vars, value, f.state, scope, stack)
            for g in bound:
                pending = (
                    (g,)
                    if g.kind != "next"
                    else self.with_items(items[1:], body, g.state, scope, stack)
                )
                for exit_ in pending:
                    outputs.extend(self.with_exit(exit_, f.value, location))
        return unique(outputs)

    def with_exit(self, pending: Flow, manager: Value, node: ast.expr) -> tuple[Flow, ...]:
        """Apply the context's release or transaction semantics."""
        if isinstance(manager, ClosingContext):
            resource = manager.resource
        elif isinstance(manager, Resource):
            if manager.kind is ResourceKind.CONNECTION:
                return self.may_raise(
                    (pending,), pending.state, node, "sqlite", "transaction exit may fail"
                )
            resource = manager
        else:
            resource = None
        if resource is not None:
            return tuple(
                replace(pending, state=f.state) if f.kind == "next" else f
                for f in self.close(pending.state, resource, node, "with releases handle")
            )
        outputs = [pending]
        if pending.kind == "raise":
            outputs.append(
                Flow(pending.state.note(node.lineno, "opaque context may suppress error"))
            )
        return self.may_raise(outputs, pending.state, node, "?", "context exit may raise")

    def literal_iterations(
        self, node: ast.expr, scope: Scope, state: State
    ) -> tuple[Value, ...] | None:
        if (
            isinstance(node, (ast.List, ast.Tuple))
            and len(node.elts) <= 16
            and all(isinstance(e, ast.Constant) for e in node.elts)
        ):
            return tuple(literal(e) for e in node.elts)
        if (
            isinstance(node, ast.Call)
            and self.module.resolve(node.func, scope, state) == "builtins.range"
        ):
            try:
                exact = literal_range(node)
                size = len(exact) if exact is not None else 17
            except (TypeError, ValueError, OverflowError):
                return None
            if size <= 16:
                return (Atom.UNKNOWN,) * size
        return None

    def for_start(
        self, node: ast.For, state: State, scope: Scope, stack: CallStack
    ) -> tuple[tuple[Value, ...] | None, deque[LoopEntry], list[Flow]]:
        """Evaluate iter() once and carry next() effects around the loop."""
        items = self.literal_iterations(node.iter, scope, state)
        work, failures = deque(), []
        for flow in self.expressions.evaluate(node.iter, state, scope, stack):
            if flow.kind != "next":
                failures.append(flow)
                continue
            if (
                flow.value in NON_ITERABLE
                or isinstance(flow.value, ClosingContext)
                or isinstance(flow.value, Resource)
                and flow.value.kind is ResourceKind.CONNECTION
            ):
                failures.extend(
                    self.may_raise(
                        (), flow.state, node, "TypeError", "iter() called on a non-iterable"
                    )
                )
                continue
            next_error = ()
            if isinstance(flow.value, Resource):
                next_error = operation_errors(flow.value, "__next__")
            elif flow.value is Atom.KEY_ITERABLE:
                if not isinstance(node.iter, (ast.Dict, ast.Set)) and key_loop_may_mutate(node):
                    next_error = ("RuntimeError",)
            elif flow.value not in BUILTIN_ITERABLES:
                next_error = (NEXT_ERROR,)
                failures.extend(self.may_raise((), flow.state, node, "?", "iter() may raise"))
            work.append((flow.state, 0, next_error))
        return items, work, failures

    def loop(
        self, node: ast.For | ast.While, state: State, scope: Scope, stack: CallStack
    ) -> tuple[Flow, ...]:
        """Propagate each distinct header state once until the worklist is empty."""
        to_else = []
        if isinstance(node, ast.For):
            items, work, outputs = self.for_start(node, state, scope, stack)
        else:
            items = None
            work, outputs = deque([(state, 0, ())]), []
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
                for f in self.expressions.condition(node.test, current, scope, stack):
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
                if next_error:
                    outputs.extend(
                        self.may_raise((), current, node, next_error, "next() may raise")
                    )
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


def analyze(
    source: str | bytes, filename: str = "<input>", options: Options | None = None
) -> Result:
    """Analyze functions and methods in one Python module without executing it."""
    options = options or Options()
    if options.state_limit < 1 or options.summary_limit < 1:
        raise ValueError("state_limit and summary_limit must be positive")
    tree = ast.parse(source, filename=filename)
    # ast.parse accepts some invalid control transfers, including module-level return.
    compile(tree, filename, "exec", dont_inherit=True)
    return Analyzer(tree, options).run()
