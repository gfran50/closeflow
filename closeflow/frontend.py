"""Collect supported scopes and resolve stable file API names."""

import ast
from collections import defaultdict
from collections.abc import Iterable, Iterator, Set
from dataclasses import dataclass

from .model import Atom, State, Symbol, Value
from .protocols import API_REFERENCES


class Bindings(ast.NodeVisitor):
    def __init__(self, body):
        self.writes = defaultdict(list)
        self.external = set()
        self.suspends = False
        for stmt in body:
            self.visit(stmt)

    def visit_Name(self, node):
        if isinstance(node.ctx, (ast.Store, ast.Del)):
            self.writes[node.id].append(None)

    def visit_Import(self, node):
        for item in node.names:
            visible = item.asname or item.name.split(".")[0]
            self.writes[visible].append(item.name if item.asname else visible)

    def visit_ImportFrom(self, node):
        for item in node.names:
            if node.level or not node.module:
                target = None
            else:
                target = f"{node.module}.{item.name}"
            self.writes[item.asname or item.name].append(target)

    def visit_FunctionDef(self, node):
        self.writes[node.name].append(node)

    visit_AsyncFunctionDef = visit_FunctionDef
    visit_ClassDef = visit_FunctionDef

    def visit_Global(self, node):
        self.external.update(node.names)

    visit_Nonlocal = visit_Global

    def visit_ExceptHandler(self, node):
        if node.name:
            self.writes[node.name].append(None)
        self.generic_visit(node)

    def visit_MatchAs(self, node):
        if node.name:
            self.writes[node.name].append(None)
        self.generic_visit(node)

    visit_MatchStar = visit_MatchAs

    def visit_Yield(self, node):
        self.suspends = True

    visit_YieldFrom = visit_Yield
    visit_Await = visit_Yield


@dataclass
class Scope:
    node: ast.FunctionDef | ast.AsyncFunctionDef
    name: str
    bindings: Bindings
    locals: set[str]


def signature_names(node: ast.FunctionDef | ast.AsyncFunctionDef) -> tuple[str, ...]:
    return tuple(
        arg.arg
        for arg in (
            *node.args.posonlyargs,
            *node.args.args,
            *node.args.kwonlyargs,
            node.args.vararg,
            node.args.kwarg,
        )
        if arg is not None
    )


def literal(node: ast.AST | None) -> Value:
    if isinstance(node, ast.Constant):
        if node.value is None:
            return Atom.NONE
        if node.value is True:
            return Atom.TRUE
        if node.value is False:
            return Atom.FALSE
        if type(node.value) in (str, bytes):
            return Atom.NONEMPTY_TEXT if node.value else Atom.EMPTY_TEXT
        if node.value:
            return Atom.TRUTHY
        return Atom.NONNONE_FALSE
    return Atom.UNKNOWN


def test_leaves(node: ast.expr) -> Iterator[ast.Name]:
    if isinstance(node, ast.Name):
        yield node
    elif isinstance(node, ast.BoolOp):
        for operand in node.values:
            yield from test_leaves(operand)
    elif isinstance(node, ast.UnaryOp) and isinstance(node.op, ast.Not):
        yield from test_leaves(node.operand)


def truth_only_parameters(scope: Scope) -> set[str]:
    """Select unchanged unannotated parameters used only in repeated truth tests."""
    args = scope.node.args
    candidates = {
        arg.arg
        for arg in (*args.posonlyargs, *args.args, *args.kwonlyargs)
        if arg.annotation is None
        and arg.arg not in scope.bindings.writes
        and arg.arg not in scope.bindings.external
    }
    if not candidates:
        return set()
    tested = set()
    loads = defaultdict(list)
    for stmt in scope.node.body:
        for node in ast.walk(stmt):
            if isinstance(node, (ast.If, ast.IfExp, ast.While, ast.Assert)):
                tested.update(test_leaves(node.test))
            elif isinstance(node, ast.Name) and isinstance(node.ctx, ast.Load):
                if node.id in candidates:
                    loads[node.id].append(node)
    return {
        name
        for name, uses in loads.items()
        if len(uses) >= 2 and all(use in tested for use in uses)
    }


def integer_literal(node: ast.expr) -> int | None:
    if isinstance(node, ast.Constant) and type(node.value) in (int, bool):
        return int(node.value)
    if isinstance(node, ast.UnaryOp) and isinstance(node.op, (ast.UAdd, ast.USub)):
        value = integer_literal(node.operand)
        if value is not None:
            return -value if isinstance(node.op, ast.USub) else value
    return None


def literal_range(node: ast.Call) -> range | None:
    """Resolve a call to built-in range when its argument values are known."""
    if any(isinstance(arg, ast.Starred) for arg in node.args):
        return None
    if any(kw.arg is None for kw in node.keywords):
        return None
    if node.keywords or not 1 <= len(node.args) <= 3:
        raise TypeError("range requires one to three positional arguments")
    values = [integer_literal(arg) for arg in node.args]
    if any(
        value is None and isinstance(arg, ast.Constant) for value, arg in zip(values, node.args)
    ):
        raise TypeError("range requires integer arguments")
    if all(value is not None for value in values):
        return range(*values)
    return None


def key_loop_may_mutate(node: ast.For) -> bool:
    """Prove a loop body only reads keys or updates bare local bindings."""
    harmless = (
        ast.Pass,
        ast.Break,
        ast.Continue,
        ast.Return,
        ast.Expr,
        ast.Assign,
        ast.Name,
        ast.Constant,
        ast.Load,
        ast.Store,
    )
    return any(
        not isinstance(part, harmless)
        for root in (node.target, *node.body)
        for part in ast.walk(root)
    )


def bind_call(
    scope: Scope, positional: tuple[Value, ...], keywords: tuple[tuple[str, Value], ...]
) -> tuple[tuple[str, Value], ...] | None:
    args = scope.node.args
    parameters = (*args.posonlyargs, *args.args)
    names = [arg.arg for arg in parameters]
    if args.vararg or args.kwarg or len(positional) > len(names):
        return None
    env = dict(zip(names, positional))
    keyword_names = set(names[len(args.posonlyargs) :]) | {a.arg for a in args.kwonlyargs}
    for name, value in keywords:
        if name not in keyword_names or name in env:
            return None
        env[name] = value

    required_count = len(names) - len(args.defaults)
    defaults = dict(zip(names[required_count:], args.defaults))
    for arg, default in zip(args.kwonlyargs, args.kw_defaults):
        if default is not None:
            defaults[arg.arg] = default
    for name in signature_names(scope.node):
        if name not in env:
            if name not in defaults:
                return None
            env[name] = literal(defaults[name])
    return tuple(sorted(env.items()))


def module_statements(body: list[ast.stmt]) -> Iterator[ast.stmt]:
    """Include both sides of platform guards as possible entry points."""
    for stmt in body:
        if isinstance(stmt, ast.If):
            yield from module_statements(stmt.body)
            yield from module_statements(stmt.orelse)
        else:
            yield stmt


class Module:
    """Lexical bindings for one module, including directly callable helpers."""

    def __init__(self, tree: ast.Module) -> None:
        self.body = tree.body
        self.scopes: list[Scope] = []
        bindings = Bindings(tree.body)
        self.globals = {
            name: Symbol(writes[0])
            for name, writes in bindings.writes.items()
            if len(writes) == 1 and isinstance(writes[0], str)
        }
        self.bound = set(bindings.writes)
        self.wildcard = "*" in self.bound
        self.helpers: dict[str, Scope] = {}
        for node in module_statements(tree.body):
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                scope = self.add_scope(node, node.name)
                if (
                    node in tree.body
                    and bindings.writes[node.name] == [node]
                    and not node.decorator_list
                ):
                    self.helpers[node.name] = scope
            elif isinstance(node, ast.ClassDef):
                for item in node.body:
                    if isinstance(item, (ast.FunctionDef, ast.AsyncFunctionDef)):
                        self.add_scope(item, f"{node.name}.{item.name}")
        mutated_globals = set().union(*(scope.bindings.external for scope in self.scopes))
        self.bound.update(mutated_globals)
        for name in mutated_globals:
            self.globals.pop(name, None)
            self.helpers.pop(name, None)
        if not self.wildcard:
            self.record_aliases(bindings, mutated_globals)

    def record_aliases(self, bindings: Bindings, mutated: set[str]) -> None:
        """Propagate single-write, unconditional module aliases in source order."""
        for stmt in self.body:
            if isinstance(stmt, ast.Assign):
                targets = stmt.targets
            elif isinstance(stmt, ast.AnnAssign) and stmt.value is not None:
                targets = [stmt.target]
            else:
                continue
            name = self.resolve(stmt.value, None, State())
            if name not in API_REFERENCES:
                continue
            for target in targets:
                if (
                    isinstance(target, ast.Name)
                    and target.id not in mutated
                    and len(bindings.writes[target.id]) == 1
                ):
                    self.globals[target.id] = Symbol(name)

    def annotation_name(self, node: ast.expr | None) -> str | None:
        """Resolve simple forward references without executing annotation code."""
        if node is None:
            return None
        if isinstance(node, ast.Constant) and isinstance(node.value, str):
            parts = node.value.strip().split(".")
            if not all(part.isidentifier() for part in parts):
                return None
            base = self.resolve(ast.Name(id=parts[0], ctx=ast.Load()), None, State())
            return ".".join([base, *parts[1:]]) if base else None
        return self.resolve(node, None, State())

    def is_context_generator(self, node: ast.FunctionDef) -> bool:
        """Accept standalone yields under a single standard context manager decorator."""
        if len(node.decorator_list) != 1:
            return False
        if self.resolve(node.decorator_list[0], None, State()) != "contextlib.contextmanager":
            return False
        statements = {stmt.value for stmt in ast.walk(node) if isinstance(stmt, ast.Expr)}
        return all(
            not isinstance(expr, (ast.YieldFrom, ast.Await))
            and (not isinstance(expr, ast.Yield) or expr in statements)
            for expr in ast.walk(node)
        )

    def add_scope(self, node: ast.FunctionDef | ast.AsyncFunctionDef, name: str) -> Scope:
        bindings = Bindings(node.body)
        locals_ = (set(bindings.writes) | set(signature_names(node))) - bindings.external
        scope = Scope(node, name, bindings, locals_)
        self.scopes.append(scope)
        return scope

    def resolve(self, node: ast.AST, scope: Scope | None, state: State) -> str | None:
        if isinstance(node, ast.Name):
            value = state.lookup(node.id)
            if isinstance(value, Symbol):
                return value.name
            if scope is not None and (
                node.id in scope.locals or node.id in scope.bindings.external
            ):
                return None
            if node.id in self.globals:
                return self.globals[node.id].name
            if not self.wildcard and node.id not in self.bound:
                return f"builtins.{node.id}"
        if isinstance(node, ast.Attribute):
            base = self.resolve(node.value, scope, state)
            if base:
                return f"{base}.{node.attr}"
        return None

    def module_acquisitions(self, acquisitions: Set[str]) -> Iterator[tuple[ast.Call, str]]:
        """Find statically named constructors in code outside function entry scopes."""
        pending = list(reversed(self.body))
        while pending:
            node = pending.pop()
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda)):
                if not isinstance(node, ast.Lambda):
                    pending.extend(node.decorator_list)
                pending.extend(node.args.defaults)
                pending.extend(expr for expr in node.args.kw_defaults if expr is not None)
                continue
            if isinstance(node, ast.Call):
                name = self.resolve(node.func, None, State())
                if name in acquisitions:
                    yield node, name
            pending.extend(reversed(list(ast.iter_child_nodes(node))))

    def helper(self, node: ast.AST, scope: Scope) -> Scope | None:
        if (
            isinstance(node, ast.Name)
            and node.id not in scope.locals
            and node.id not in scope.bindings.external
            and not self.wildcard
        ):
            return self.helpers.get(node.id)
        return None

    def acquisition_roots(self, acquisitions: Set[str]) -> set[int]:
        """Over-select local entry scopes that could introduce an analyzed handle."""
        aliases = {
            "open",
            *(name for name, value in self.globals.items() if value.name in acquisitions),
        }
        members = {"open", "makefile", *(name.rsplit(".", 1)[-1] for name in acquisitions)}
        direct: set[int] = set()
        dependencies: dict[int, set[int]] = {}
        for scope in self.scopes:
            line = scope.node.lineno
            dependencies[line] = set()
            body_nodes: Iterable[ast.AST] = (n for stmt in scope.node.body for n in ast.walk(stmt))
            for node in body_nodes:
                if (
                    (isinstance(node, ast.Name) and node.id in aliases)
                    or (isinstance(node, ast.Attribute) and node.attr in members)
                    or (
                        isinstance(node, ast.ImportFrom)
                        and node.level == 0
                        and any(f"{node.module}.{item.name}" in acquisitions for item in node.names)
                    )
                ):
                    direct.add(line)
                if isinstance(node, ast.Call):
                    helper = self.helper(node.func, scope)
                    if helper:
                        dependencies[line].add(helper.node.lineno)
        old = set()
        while old != direct:
            old = direct.copy()
            direct.update(line for line, targets in dependencies.items() if targets & old)
        return direct
