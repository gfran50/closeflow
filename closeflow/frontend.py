"""Collect supported scopes and resolve stable file API names."""

import ast
from collections import defaultdict
from dataclasses import dataclass

from .model import Atom, State, Symbol, Value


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


def signature_names(node):
    return tuple(
        arg.arg
        for arg in (*node.args.posonlyargs, *node.args.args, *node.args.kwonlyargs,
                    node.args.vararg, node.args.kwarg)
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


def test_leaves(node):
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
        arg.arg for arg in (*args.posonlyargs, *args.args, *args.kwonlyargs)
        if arg.annotation is None and arg.arg not in scope.bindings.writes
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
    return {name for name, uses in loads.items()
            if len(uses) >= 2 and all(use in tested for use in uses)}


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
    if any(value is None and isinstance(arg, ast.Constant) for value, arg in zip(values, node.args)):
        raise TypeError("range requires integer arguments")
    if all(value is not None for value in values):
        return range(*values)
    return None


def bind_call(scope, positional, keywords):
    args = scope.node.args
    parameters = (*args.posonlyargs, *args.args)
    names = [arg.arg for arg in parameters]
    if args.vararg or args.kwarg or len(positional) > len(names):
        return None
    env = dict(zip(names, positional))
    keyword_names = set(names[len(args.posonlyargs):]) | {a.arg for a in args.kwonlyargs}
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


class Module:
    def __init__(self, tree):
        self.scopes = []
        bindings = Bindings(tree.body)
        self.globals = {
            name: Symbol(writes[0])
            for name, writes in bindings.writes.items()
            if len(writes) == 1 and isinstance(writes[0], str)
        }
        self.bound = set(bindings.writes)
        self.wildcard = "*" in self.bound
        self.helpers = {}
        for node in tree.body:
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                scope = self.add_scope(node, node.name)
                if bindings.writes[node.name] == [node] and not node.decorator_list:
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

    def add_scope(self, node, name):
        bindings = Bindings(node.body)
        locals_ = (set(bindings.writes) | set(signature_names(node))) - bindings.external
        scope = Scope(node, name, bindings, locals_)
        self.scopes.append(scope)
        return scope

    def resolve(self, node: ast.AST, scope: Scope, state: State) -> str | None:
        if isinstance(node, ast.Name):
            value = state.lookup(node.id)
            if isinstance(value, Symbol):
                return value.name
            if node.id in scope.locals or node.id in scope.bindings.external:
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

    def helper(self, node: ast.AST, scope: Scope) -> Scope | None:
        if (isinstance(node, ast.Name) and node.id not in scope.locals
                and node.id not in scope.bindings.external and not self.wildcard):
            return self.helpers.get(node.id)
        return None

    def acquisition_roots(self, openers):
        """Over-select local entry scopes that could introduce an analyzed handle."""
        aliases = {"open", *(name for name, value in self.globals.items() if value.name in openers)}
        direct = set()
        dependencies = {}
        for scope in self.scopes:
            line = scope.node.lineno
            dependencies[line] = set()
            body_nodes = (n for stmt in scope.node.body for n in ast.walk(stmt))
            for node in body_nodes:
                if ((isinstance(node, ast.Name) and node.id in aliases)
                        or (isinstance(node, ast.Attribute) and node.attr == "open")
                        or (isinstance(node, ast.ImportFrom)
                            and any(item.name == "open" for item in node.names))):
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
