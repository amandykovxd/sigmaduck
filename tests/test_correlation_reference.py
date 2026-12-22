"""Correlations compared with a reference implementation in plain Python, on small random
event sets with equal times, missing times and NULL values.

The reference follows the definitions in the README and shares no logic with the SQL: it
lists every time window as a set of events and drops those contained in another one,
lists every chain of events for temporal_ordered, and joins windows that share an event.
"""

from __future__ import annotations

import datetime as dt
from collections.abc import Iterable
from dataclasses import dataclass, field
from itertools import pairwise, product
from typing import Any

import duckdb
import yaml
from hypothesis import assume, given, settings
from hypothesis import strategies as st

from sigmaduck import Compiler, FieldMapping, RuleParseError, RuleSet, SigmaRule, load_rules_text
from sigmaduck.correlation import CorrelationRule, ResolvedCorrelation
from sigmaduck.correlation_sql import compile_correlation
from sigmaduck.engine import Dataset, prefilter_query
from sigmaduck.mapping import parse_mapping

Event = dict[str, Any]
Row = tuple[int, int, tuple[Any, ...], int, int, list[int]]  # start, end, group, value, events, events per rule

# --- the reference -----------------------------------------------------------------------


@dataclass
class Member:
    """What a correlation counts or looks for in one of its groups: an event, with the
    rules it stands for and its values. For an event_count, a match of a nested correlation
    is a member of its own; its events are those at which it first held."""

    id: Any
    t: int
    events: dict[int, Event] = field(default_factory=dict)
    rules: set[int] = field(default_factory=set)
    values: set[Any] = field(default_factory=set)


def group_members(tree: ResolvedCorrelation, events: list[Event]) -> dict[tuple[Any, ...], list[Member]]:
    groups: dict[tuple[Any, ...], dict[Any, Member]] = {}
    for i, child in enumerate(tree.children):
        if isinstance(child, SigmaRule):
            found: list[tuple[Any, Event, dict[str, Any]]] = [(e["id"], e, {}) for e in events if e[str(child.name)] and e["t"] is not None]
        elif tree.rule.type == "event_count":
            found = [((i, n), e, group) for n, e, group in first_held(child, events)]
        else:
            found = [(e["id"], e, group) for _, e, group in holds_at(child, events)]
        for identity, event, inner_group in found:
            names = {n: tree.field_name(n, i) for n in (*tree.rule.group_by, *tree.rule.fields)}
            value = {n: inner_group[f] if f in inner_group else event.get(f) for n, f in names.items()}
            key = tuple(value[n] for n in tree.rule.group_by)
            if None in key:
                continue
            member = groups.setdefault(key, {}).setdefault(identity, Member(identity, event["t"]))
            member.events[event["id"]] = event
            member.rules.add(i)
            counted = tuple(value[n] for n in tree.rule.fields)
            if None not in counted:
                member.values.add(counted)
    return {k: list(m.values()) for k, m in groups.items()}


def count(rule: CorrelationRule, window: Iterable[Member]) -> int:
    window = list(window)
    if rule.type == "event_count":
        return len(window)
    return len(set().union(*(m.values if rule.type == "value_count" else m.rules for m in window)))


def condition_holds(rule: CorrelationRule, n: int) -> bool:
    if rule.condition is None:
        return n >= len(rule.rules)
    assert not isinstance(rule.condition, str)
    results = {"gt": lambda v: n > v, "gte": lambda v: n >= v, "lt": lambda v: n < v, "lte": lambda v: n <= v, "eq": lambda v: n == v, "neq": lambda v: n != v}
    return all(results[op](v) for op, v in rule.condition.comparisons)


def chains(rule: CorrelationRule, members: list[Member]) -> list[tuple[Member, ...]]:
    """One event per rule, in order, each another one than the one before, in one timespan."""
    candidates = [[m for m in members if i in m.rules] for i in range(len(rule.rules))]
    return [c for c in product(*candidates) if all(a.t <= b.t and a is not b for a, b in pairwise(c)) and c[-1].t - c[0].t <= rule.timespan_seconds]


def satisfying_windows(rule: CorrelationRule, members: list[Member]) -> list[tuple[set[Any], int]]:
    """The events (ids) of every window that satisfies the condition, with its count."""
    if rule.type == "temporal_ordered" and len(rule.rules) > 1:  # one rule has no order: same as temporal
        return [({m.id for m in members if c[0].t <= m.t <= c[-1].t}, len(rule.rules)) for c in chains(rule, members)]
    windows: list[set[Any]] = []
    for first, last in product(members, members):
        if first.t <= last.t <= first.t + rule.timespan_seconds:
            windows.append({m.id for m in members if first.t <= m.t <= last.t})
    full = [w for w in windows if not any(w < other for other in windows)]
    counted = [(w, count(rule, (m for m in members if m.id in w))) for w in full]
    return [(w, n) for w, n in counted if condition_holds(rule, n)]


def joined(windows: list[tuple[set[Any], int]]) -> list[tuple[set[Any], int]]:
    """Windows that share an event become one, with the highest count."""
    out: list[tuple[set[Any], int]] = []
    for ids, n in windows:
        for other in [o for o in out if o[0] & ids]:
            out.remove(other)
            ids, n = ids | other[0], max(n, other[1])
        out.append((ids, n))
    return out


def reference(tree: ResolvedCorrelation, events: list[Event]) -> list[Row]:
    rows: list[Row] = []
    for key, members in group_members(tree, events).items():
        for ids, n in joined(satisfying_windows(tree.rule, members)):
            inside = [m for m in members if m.id in ids]
            per_rule = [sum(i in m.rules for m in inside) for i in range(len(tree.children))]
            rows.append((min(m.t for m in inside), max(m.t for m in inside), key, n, len(inside), per_rule))
    return sorted(rows)


def holds_at(tree: ResolvedCorrelation, events: list[Event]) -> list[tuple[Any, Event, dict[str, Any]]]:
    """``(member, event, group)`` for the events that a nested correlation stands for."""
    rule = tree.rule
    # A condition that a further event can make false is only known when none can be added
    lowest, highest = 0 if rule.type == "value_count" else 1, len(rule.rules) if rule.type.startswith("temporal") else 20
    settled = all(condition_holds(rule, n + 1) for n in range(lowest, highest) if condition_holds(rule, n))
    out: list[tuple[Any, Event, dict[str, Any]]] = []
    for key, members in group_members(tree, events).items():
        ends = {c[-1].id for c in chains(rule, members)} if rule.type == "temporal_ordered" else set()
        for m in members:
            window = [o for o in members if m.t - rule.timespan_seconds <= o.t <= m.t]
            first = min(o.t for o in window)
            full = not any(m.t < o.t <= first + rule.timespan_seconds for o in members)
            if m.id in ends if rule.type == "temporal_ordered" else condition_holds(rule, count(rule, window)) and (settled or full):
                out += [(m.id, e, dict(zip(rule.group_by, key, strict=True))) for e in m.events.values()]
    return out


def first_held(tree: ResolvedCorrelation, events: list[Event]) -> list[tuple[int, Event, dict[str, Any]]]:
    """``(number of the match, event, group)`` for each match of a nested correlation:
    the first event at which it holds, or several events with the same time."""
    held = holds_at(tree, events)
    out: list[tuple[int, Event, dict[str, Any]]] = []
    number = 0
    for key, members in group_members(tree, events).items():
        group = dict(zip(tree.rule.group_by, key, strict=True))
        for ids, _ in joined(satisfying_windows(tree.rule, members)):
            number += 1
            inside = [e for member, e, g in held if g == group and member in ids]
            out += [(number, e, group) for e in inside if e["t"] == min(o["t"] for o in inside)]
    return out


# --- random rules and events --------------------------------------------------------------

BASE_RULES = "---\n".join(f"title: {n}\nname: {n}\ndetection:\n  s: {{{n}: 1}}\n  condition: s\n" for n in "abc")
TIME = dt.datetime(2026, 12, 1, 9)
OPERATORS = ("gt", "gte", "lt", "lte", "eq", "neq")

text = st.sampled_from(["x", "x", "x", "y", None])
number = st.sampled_from([1, 1, 2, 3, None])
flag = st.booleans()
often = st.sampled_from([True, True, False])
time = st.sampled_from([*range(13), None])
event = st.fixed_dictionaries(
    {"t": time, "a": often, "b": often, "c": flag, "u": text, "w": text, "v": number, "z": number, "p": flag, "q": flag, "o": flag},
)
event_lists = st.lists(event, min_size=2, max_size=9).map(lambda rows: [{"id": i, **e} for i, e in enumerate(rows)])


@st.composite
def correlation(draw: st.DrawFn, name: str, required: tuple[str, ...] = (), key: str = "u") -> dict[str, Any]:
    """A correlation over some of the rules a, b, c. ``who`` and ``what`` are aliases for
    fields that differ between the rules; ``u``, ``w`` (keys), ``v``, ``z`` (values) are
    fields. ``key`` takes the place of ``u``."""
    ctype = draw(st.sampled_from(["event_count", "value_count", "temporal", "temporal_ordered"]))
    rules = [*required, *draw(st.lists(st.sampled_from("abc"), min_size=0 if required else 1, max_size=3 - len(required), unique=True))]
    rules = draw(st.permutations(rules))
    c: dict[str, Any] = {
        "type": ctype,
        "rules": rules,
        "group-by": draw(st.sampled_from([[], [key], ["w"], ["who"], [key, "w"], ["who", "w"]])),
        "timespan": f"{draw(st.integers(1, 6))}s",
        "aliases": {
            # without an entry for a nested correlation, who is its group of that name
            "who": {r: draw(st.sampled_from([key, "w"])) for r in rules if r not in required or draw(flag)},
            "what": {r: draw(st.sampled_from("vz")) for r in rules},
        },
    }
    c["aliases"] = {alias: by_rule for alias, by_rule in c["aliases"].items() if by_rule}
    numbers = st.integers(0, 4)
    if ctype in ("event_count", "value_count") or (ctype == "temporal" and draw(flag)):
        c["condition"] = draw(st.dictionaries(st.sampled_from(OPERATORS), numbers, min_size=1, max_size=2))
    if ctype == "value_count":
        c["condition"]["field"] = draw(st.sampled_from([["v"], ["what"], ["v", "z"], [key], ["v", key]]))
    return {"title": name, "name": name, "correlation": c}


def single(key: str = "u") -> st.SearchStrategy[list[dict[str, Any]]]:
    return correlation("top", key=key).map(lambda top: [top])


def nested(key: str = "u") -> st.SearchStrategy[list[dict[str, Any]]]:
    inner, middle = correlation("inner", key=key), correlation("middle", ("inner",), key)
    two = st.tuples(inner, correlation("top", ("inner",), key))
    three = st.tuples(inner, middle, st.sampled_from([("middle",), ("middle", "inner")]).flatmap(lambda refs: correlation("top", refs, key)))
    return (two | two | three).map(list)


con = duckdb.connect()
con.execute("SET threads = 1")
COLUMNS = {"id": "INTEGER", "ts": "TIMESTAMP"} | dict.fromkeys("abcpqo", "INTEGER") | dict.fromkeys("uw", "VARCHAR") | dict.fromkeys("vz", "INTEGER")
con.execute(f"CREATE TABLE events ({', '.join(f'{name} {ctype}' for name, ctype in COLUMNS.items())})")


def mapping(entries: dict[str, str]) -> FieldMapping:
    """One log-source entry per flag column. The field "acct" is in another column for each
    entry, and an event can match several of them: then the first one counts."""
    sources = [{"name": flag, "conditions": {flag: 1}, "fields": {"acct": column}} for flag, column in entries.items()]
    return parse_mapping({"name": "test", "timestamp": "ts", "logsources": sources})


def as_mapped(event: Event, entries: dict[str, str]) -> Event:
    """What the rules see of an event through that mapping."""
    matching = [column for flag, column in entries.items() if event[flag]]
    return event | ({"acct": event.get(matching[0])} if matching else {"a": False, "b": False, "c": False})


def compare(rules: list[dict[str, Any]], events: list[Event], entries: dict[str, str] | None = None) -> None:
    try:
        loaded = load_rules_text(BASE_RULES + "---\n" + yaml.safe_dump_all(rules))
    except RuleParseError as e:
        assert "can never hold" in str(e)
        assume(False)
    top = loaded[-1]
    assert isinstance(top, CorrelationRule)
    tree = RuleSet(loaded).resolve(top)
    con.execute("DELETE FROM events")
    if events:
        times = [None if e["t"] is None else TIME + dt.timedelta(seconds=e["t"]) for e in events]
        rows = [[t if c == "ts" else e[c] for c in COLUMNS] for t, e in zip(times, events, strict=True)]
        con.executemany(f"INSERT INTO events VALUES ({', '.join('?' for _ in COLUMNS)})", rows)
    compiled = compile_correlation(Compiler(mapping(entries or {}), schema=Dataset.from_relation(con, "events")), tree)
    expected = reference(tree, [as_mapped(e, entries) for e in events] if entries else events)
    if compiled.always_false:
        assert expected == []
    for q in (compiled.query("events"), compiled.query("events", prefilter_query)):
        got = []
        for row in con.execute(q.text(), q.params()).fetchall():
            start, end, group, value, event_count, per_rule = compiled.unpack(row)
            assert list(per_rule) == list(top.rules)
            seconds = [int((t - TIME).total_seconds()) for t in (start, end)]
            got.append((seconds[0], seconds[1], tuple(group.values()), value, event_count, list(per_rule.values())))
        assert sorted(got) == expected, q.inline()
        assert [r[0] for r in got] == sorted(r[0] for r in got)


@settings(max_examples=300, deadline=None)
@given(single(), event_lists)
def test_sql_equals_reference(rules: list[dict[str, Any]], events: list[Event]) -> None:
    compare(rules, events)


@settings(max_examples=250, deadline=None)
@given(nested(), event_lists)
def test_nested_correlation_equals_reference(rules: list[dict[str, Any]], events: list[Event]) -> None:
    compare(rules, events)


@settings(max_examples=250, deadline=None)
@given(single("acct") | nested("acct"), event_lists, st.sampled_from([{"p": "u", "q": "w", "o": "nowhere"}, {"p": "u", "o": "nowhere"}]))
def test_field_in_different_columns_equals_reference(rules: list[dict[str, Any]], events: list[Event], entries: dict[str, str]) -> None:
    compare(rules, events, entries)  # the data has no column "nowhere"
