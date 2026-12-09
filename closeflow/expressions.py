"""Abstract evaluation of values, comparisons and short-circuit expressions."""

from __future__ import annotations

import ast
from collections.abc import Iterable
from dataclasses import replace
from typing import TYPE_CHECKING

from .frontend import Scope, literal
from .model import (
    Atom,
    BoundMethod,
    CallStack,
    ClosingContext,
    Flow,
    Guard,
    Resource,
    ResourceKind,
    State,
    Symbol,
    Value,
    owns_focus,
    unique,
)
from .protocols import (
    API_REFERENCES,
    STANDARD_STREAMS,
    borrowed_method,
    standard_stream,
)

if TYPE_CHECKING:
    from .engine import Analyzer

BUILTIN_DISPLAYS = (ast.List, ast.Tuple, ast.Set, ast.Dict)
TRUE_VALUES = frozenset({Atom.PATH, Atom.SOCKET, Atom.TRUE, Atom.TRUTHY, Atom.NONEMPTY_TEXT})
FALSE_VALUES = frozenset({Atom.NONE, Atom.FALSE, Atom.FALSY, Atom.NONNONE_FALSE, Atom.EMPTY_TEXT})
OperandPath = tuple[State, tuple[Value, ...], Flow | None]
TruthChoice = tuple[State, bool]


class Expressions:
    """Evaluate operands in source order, keeping abrupt paths separate."""

    def __init__(self, analyzer: Analyzer) -> None:
        self.analyzer = analyzer

    def evaluate(
        self, node: ast.expr | None, state: State, scope: Scope, stack: CallStack
    ) -> Iterable[Flow]:
        if node is None:
            return (Flow(state),)
        self.analyzer.tick()
        match node:
            case ast.Name():
                return (Flow(state, value=self.name(node, state, scope)),)
            case ast.Constant():
                return (Flow(state, value=literal(node)),)
            case ast.Call():
                return self.analyzer.call(node, state, scope, stack)
            case ast.NamedExpr():
                return self.bind_expression(node, state, scope, stack)
            case ast.IfExp():
                return self.conditional_value(node, state, scope, stack)
            case ast.BoolOp():
                return self.boolean_expression(node, state, scope, stack)
            case ast.UnaryOp(op=ast.Not(), operand=operand):
                return [
                    replace(f, value=Atom.FALSE if f.value is Atom.TRUE else Atom.TRUE)
                    if f.kind == "next"
                    else f
                    for f in self.condition(operand, state, scope, stack)
                ]
            case ast.Compare():
                return self.compare(node, state, scope, stack)
            case ast.Attribute():
                return self.attribute(node, state, scope, stack)
            case (
                ast.ListComp() | ast.SetComp() | ast.DictComp() | ast.GeneratorExp() | ast.Lambda()
            ):
                return self.suspended_expression(node, state, scope)
            case _:
                return self.composite(node, state, scope, stack)

    def name(self, node: ast.Name, state: State, scope: Scope) -> Value:
        value = state.lookup(node.id)
        if value is Atom.UNKNOWN and node.id not in scope.locals:
            resolved = self.analyzer.module.resolve(node, scope, state)
            if resolved in API_REFERENCES:
                return Symbol(resolved)
            if resolved in STANDARD_STREAMS:
                return standard_stream(resolved)
        return value

    def attribute(
        self, node: ast.Attribute, state: State, scope: Scope, stack: CallStack
    ) -> list[Flow]:
        resolved = self.analyzer.module.resolve(node, scope, state)
        outputs = []
        for f in self.evaluate(node.value, state, scope, stack):
            if f.kind != "next":
                outputs.append(f)
                continue
            value = Atom.UNKNOWN
            if resolved in API_REFERENCES:
                value = Symbol(resolved)
            elif resolved in STANDARD_STREAMS:
                value = standard_stream(resolved)
            elif isinstance(f.value, ClosingContext) and node.attr == "thing":
                value = f.value.resource
            elif (f.value is Atom.SOCKET and node.attr == "makefile") or (
                f.value is Atom.PATH and node.attr == "open"
            ):
                value = BoundMethod(f.value, node.attr)
            elif isinstance(f.value, Resource) and node.attr == "close":
                value = BoundMethod(f.value, node.attr)
            elif isinstance(f.value, Resource) and f.value.selected:
                if f.value.kind is ResourceKind.STREAM and node.attr == "closed":
                    value = Atom.FALSE if f.state.live else Atom.UNKNOWN
                elif borrowed_method(f.value, node.attr):
                    escaped = self.analyzer.escape(f.state, node, scope, "bound method escapes")
                    outputs.append(Flow(escaped, value=Atom.UNKNOWN))
                    continue
            elif node.attr == "makefile":
                self.analyzer.unsupported(scope, node, "makefile receiver is not resolved to a socket")
            outputs.append(Flow(f.state, value=value))
        return outputs

    def bind_expression(
        self, node: ast.NamedExpr, state: State, scope: Scope, stack: CallStack
    ) -> list[Flow]:
        outputs = []
        for f in self.evaluate(node.value, state, scope, stack):
            if f.kind != "next":
                outputs.append(f)
            else:
                outputs.extend(
                    replace(g, value=f.value) if g.kind == "next" else g
                    for g in self.analyzer.store(node.target, f.value, f.state, scope, stack)
                )
        return outputs

    def conditional_value(
        self, node: ast.IfExp, state: State, scope: Scope, stack: CallStack
    ) -> list[Flow]:
        outputs = []
        for f in self.condition(node.test, state, scope, stack):
            if f.kind == "next":
                branch = node.body if f.value is Atom.TRUE else node.orelse
                outputs.extend(self.evaluate(branch, f.state, scope, stack))
            else:
                outputs.append(f)
        return outputs

    def suspended_expression(self, node: ast.expr, state: State, scope: Scope) -> tuple[Flow, ...]:
        """Mark hidden calls or ownership captures beyond expression evaluation."""
        if any(isinstance(child, ast.Call) for child in ast.walk(node)) or any(
            isinstance(child, ast.Name) and owns_focus(state.lookup(child.id))
            for child in ast.walk(node)
        ):
            self.analyzer.unsupported(scope, node, f"unmodeled expression: {type(node).__name__}")
            return ()
        return (Flow(state, value=Atom.UNKNOWN),)

    def composite(self, node: ast.expr, state: State, scope: Scope, stack: CallStack) -> list[Flow]:
        if isinstance(node, ast.Dict):
            parts = [
                part for pair in zip(node.keys, node.values) for part in pair if part is not None
            ]
        else:
            parts = [child for child in ast.iter_child_nodes(node) if isinstance(child, ast.expr)]
        outputs = []
        for current, values, failure in self.values(parts, state, scope, stack):
            if failure:
                outputs.append(failure)
                continue
            value = Atom.UNKNOWN
            if (
                isinstance(node, ast.BinOp)
                and isinstance(node.op, ast.Div)
                and values[0] is Atom.PATH
            ):
                value = Atom.PATH
            if isinstance(node, BUILTIN_DISPLAYS):
                value = (
                    Atom.KEY_ITERABLE
                    if isinstance(node, (ast.Set, ast.Dict))
                    else Atom.BUILTIN_ITERABLE
                )
                if any(map(owns_focus, values)):
                    current = self.analyzer.escape(
                        current, node, scope, "handle stored in a container"
                    )
            outputs.append(Flow(current, value=value))
        return outputs

    def values(
        self, parts: Iterable[ast.expr], state: State, scope: Scope, stack: CallStack
    ) -> list[OperandPath]:
        """Compute value tuples along normal paths and retain the first abrupt result."""
        group: list[OperandPath] = [(state, (), None)]
        for part in parts:
            next_group: list[OperandPath] = []
            for previous, values, failure in group:
                if failure:
                    next_group.append((previous, values, failure))
                    continue
                for f in self.evaluate(part, previous, scope, stack):
                    if f.kind == "next":
                        next_group.append((f.state, (*values, f.value), None))
                    else:
                        next_group.append((f.state, values, f))
            group = list(dict.fromkeys(next_group))
        return group

    def choices(self, state: State, value: Value) -> tuple[TruthChoice, ...]:
        if value in FALSE_VALUES:
            return ((state, False),)
        if isinstance(value, (Resource, ClosingContext, BoundMethod)) or value in TRUE_VALUES:
            return ((state, True),)
        if isinstance(value, Guard) and self.analyzer.options.correlate_guards:
            previous = dict(state.facts).get(value.name)
            if previous is not None:
                return ((state, previous),)
            return ((state.constrain(value, False), False), (state.constrain(value, True), True))
        return ((state, False), (state, True))

    def condition(
        self, node: ast.expr, state: State, scope: Scope, stack: CallStack
    ) -> tuple[Flow, ...]:
        if isinstance(node, ast.Constant):
            return (Flow(state, value=Atom.TRUE if node.value else Atom.FALSE),)
        outputs = []
        for f in self.evaluate(node, state, scope, stack):
            if f.kind != "next":
                outputs.append(f)
            else:
                outputs.extend(
                    Flow(s, value=Atom.TRUE if truth else Atom.FALSE)
                    for s, truth in self.choices(f.state, f.value)
                )
        return unique(outputs)

    def boolean_expression(
        self, node: ast.BoolOp, state: State, scope: Scope, stack: CallStack
    ) -> tuple[Flow, ...]:
        """Stop at the first short-circuit operand and retain its object identity."""
        active = (Flow(state),)
        finished = []
        is_and = isinstance(node.op, ast.And)
        for index, operand in enumerate(node.values):
            successors = []
            for previous in active:
                for f in self.evaluate(operand, previous.state, scope, stack):
                    if f.kind != "next" or index == len(node.values) - 1:
                        finished.append(f)
                        continue
                    for s, truth in self.choices(f.state, f.value):
                        if truth == is_and:
                            successors.append(Flow(s))
                        else:
                            value = f.value
                            if value is Atom.UNKNOWN:
                                value = Atom.TRUTHY if truth else Atom.FALSY
                            finished.append(Flow(s, value=value))
            active = unique(successors)
        return unique(finished)

    def compare(
        self, node: ast.Compare, state: State, scope: Scope, stack: CallStack
    ) -> tuple[Flow, ...]:
        active = self.evaluate(node.left, state, scope, stack)
        finished = []
        for op, right in zip(node.ops, node.comparators):
            passed = []
            for left in active:
                if left.kind != "next":
                    finished.append(left)
                    continue
                for f in self.evaluate(right, left.state, scope, stack):
                    if f.kind != "next":
                        finished.append(f)
                        continue
                    for refined, truth in self.comparison(f.state, left.value, op, f.value):
                        if truth:
                            passed.append(replace(f, state=refined))
                        else:
                            finished.append(Flow(refined, value=Atom.FALSE))
            active = unique(passed)
        return unique((*finished, *(Flow(f.state, value=Atom.TRUE) for f in active)))

    def comparison(
        self, state: State, left: Value, op: ast.cmpop, right: Value
    ) -> tuple[TruthChoice, ...]:
        identity = isinstance(op, (ast.Is, ast.IsNot))
        equality = isinstance(op, (ast.Eq, ast.NotEq))
        negate = isinstance(op, (ast.IsNot, ast.NotEq))
        if identity and Atom.NONE in (left, right):
            if not any(v in (Atom.UNKNOWN, Atom.FALSY) for v in (left, right)):
                return ((state, (left is right) != negate),)
        if identity and isinstance(left, Resource) and isinstance(right, Resource):
            if left.selected or right.selected:
                return ((state, (left.selected and right.selected) != negate),)
        bool_values = (Atom.TRUE, Atom.FALSE)
        if (identity or equality) and (left in bool_values or right in bool_values):
            boolean, compared = (left, right) if left in bool_values else (right, left)
            if isinstance(compared, Guard) or compared in bool_values:
                return tuple(
                    (s, ((boolean is Atom.TRUE) == truth) != negate)
                    for s, truth in self.choices(state, compared)
                )
        return ((state, False), (state, True))
