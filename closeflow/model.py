"""Finite abstract values and public diagnostics."""

from dataclasses import dataclass, field, replace
from enum import Enum, auto


class Atom(Enum):
    UNKNOWN = auto()
    NONE = auto()
    TRUE = auto()
    FALSE = auto()
    TRUTHY = auto()
    FALSY = auto()
    NONNONE_FALSE = auto()
    TRACKED = auto()
    OTHER_FILE = auto()
    PATH = auto()
    BUILTIN_ITERABLE = auto()
    KEY_ITERABLE = auto()
    EMPTY_TEXT = auto()
    NONEMPTY_TEXT = auto()


@dataclass(frozen=True)
class Guard:
    name: str


@dataclass(frozen=True)
class Symbol:
    name: str


Value = Atom | Guard | Symbol


@dataclass(frozen=True, order=True)
class Site:
    function: str
    line: int
    column: int


@dataclass(frozen=True)
class Event:
    line: int
    description: str


@dataclass(frozen=True)
class State:
    env: tuple[tuple[str, Value], ...] = ()
    facts: tuple[tuple[str, bool], ...] = ()
    site: Site | None = None
    live: bool = False
    active_error: str | None = None
    trace: tuple[Event, ...] = field(default=(), compare=False)

    def lookup(self, name: str, default: Value = Atom.UNKNOWN) -> Value:
        return dict(self.env).get(name, default)

    def bind(self, name: str, value: Value) -> "State":
        env = dict(self.env)
        env[name] = value
        return replace(self, env=tuple(sorted(env.items())))

    def constrain(self, guard: Guard, truth: bool) -> "State":
        facts = dict(self.facts)
        facts[guard.name] = truth
        return replace(self, facts=tuple(sorted(facts.items())))

    def note(self, line: int, description: str) -> "State":
        return replace(self, trace=extend_trace(self.trace, (Event(line, description),)))


def extend_trace(left: tuple[Event, ...], right: tuple[Event, ...]) -> tuple[Event, ...]:
    trace = left + right
    if len(trace) <= 32:
        return trace
    return trace[:8] + (Event(0, "intermediate steps omitted"),) + trace[-23:]


@dataclass(frozen=True)
class Flow:
    state: State
    kind: str = "next"
    value: Value = Atom.NONE
    error: str | None = None
    line: int = 0


@dataclass(frozen=True, order=True)
class Coverage:
    function: str
    line: int
    reason: str


@dataclass(frozen=True)
class Finding:
    acquisition: Site
    owner: str
    exit_kind: str
    exit_line: int
    trace: tuple[Event, ...]


@dataclass(frozen=True)
class Options:
    implicit_exceptions: bool = True
    helper_summaries: bool = True
    correlate_guards: bool = True
    state_limit: int = 20_000
    infer_guards: bool = True
    summary_limit: int = 2_000


@dataclass(frozen=True)
class Result:
    findings: tuple[Finding, ...]
    coverage: tuple[Coverage, ...]
    sites: tuple[Site, ...]
    states: int
    summaries: int
    truncated: bool
