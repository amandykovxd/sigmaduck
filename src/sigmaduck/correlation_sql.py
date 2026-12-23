"""Compile correlation rules to DuckDB SQL.

A correlation becomes one query. All its base rules (the detection rules it is built on,
also through nested correlations) are evaluated in a single scan of the events. Window
functions then find the time windows that satisfy the condition:

* Windows slide: a window is any run of events of one group whose last event is at most
  one ``timespan`` later than the first, both ends included. The condition is checked on
  full windows, those that no further event of the group fits into. (For a condition
  like ``gte``, that finds the same matches as checking every window.)
* Satisfying windows that share an event are one match, from its first to its last event.
* An event without a time, or with NULL in a group-by field, belongs to no window. The
  same goes for times that a program would hardly mean: infinity and years outside
  1 to 9999, for which DuckDB could fail to compute the ends of a window.
* ``event_count`` counts an event once, also if several rules match it. ``value_count``
  counts distinct values that are not NULL. ``temporal`` counts the rules that match an
  event in the window. ``temporal_ordered`` needs an event for each rule, in the order of
  the rules and each another one than the one before; events with the same time count as
  being in order.
* A nested correlation stands for the events at which its condition holds, looking back
  one timespan. An ``event_count`` counts its matches instead, each at the time when the
  condition first held.
"""

from __future__ import annotations

import re
from collections.abc import Callable, Sequence
from dataclasses import dataclass, field, replace
from typing import Any

from .compiler import HIT_COLUMN, TIME_RANGE, CompiledRule, Compiler, SourcePart, _and, _as_text, _or, _parenthesized, odd_values, render, sum_of
from .correlation import METRIC_TYPES, OPERATORS, CorrelationRule, CountCondition, ResolvedCorrelation, count_range
from .errors import SigmaDuckError, UnsupportedFeature
from .mapping import ColumnPath
from .rule import SigmaRule
from .sql import FALSE, SQL, TRUE, Param, quote_ident
from .utc import in_utc

# Selects the events that match any of the rules, with all columns of the data plus
# HIT_COLUMN, a list with one element per rule: NULL if the rule does not match.
MatchQuery = Callable[[Sequence[CompiledRule], str], SQL]


@dataclass(frozen=True)
class _Field:
    """A group-by key or counted value of an event: a column of the data or, if
    ``nested``, a key of the nested correlation, which the SQL calls ``x``."""

    sql: str
    type: str
    nested: bool = False


@dataclass(frozen=True)
class _Arm:
    """How events of one referenced rule get into the groups of a correlation. A rule has
    several arms if its log-source entries keep a field in different columns."""

    child: int  # index in CorrelationRule.rules
    fields: tuple[_Field | None, ...]  # the group-by keys, then condition.field; None: not in the data
    unit: int | None = None  # only events that match this unit ...
    after: tuple[int, ...] = ()  # ... and none of these
    nested: _Level | None = None  # only events at which this correlation holds


@dataclass(eq=False)
class _Level:
    """One correlation of the tree: the rule itself or a nested one."""

    rule: CorrelationRule
    condition: CountCondition
    arms: list[_Arm]
    suffix: str  # of its CTE names
    each_match_once: bool = False  # nested in an event_count

    @property
    def keys(self) -> list[str]:
        return [f"k{i}" for i in range(1, len(self.rule.group_by) + 1)]

    @property
    def flags(self) -> list[str]:
        """Names of the booleans that tell which rules match an event."""
        return [f"r{i}" for i in range(1, len(self.rule.rules) + 1)]

    @property
    def counts_matches(self) -> bool:
        """Whether it counts matches of nested correlations, and not only events."""
        return any(a.nested is not None and a.nested.each_match_once for a in self.arms)

    @property
    def possible(self) -> bool:
        """False if the condition can never hold, because the data lacks columns."""
        matching = len({a.child for a in self.arms})
        if self.rule.type == "value_count":
            return any(None not in a.fields for a in self.arms)
        if self.rule.type == "event_count":
            return matching > 0
        return any(self.condition.holds(n) for n in range(1, matching + 1))


@dataclass
class CompiledCorrelation:
    rule: CorrelationRule
    base: list[CompiledRule] = field(default_factory=list)  # the detection rules it is built on
    timestamp: SQL | None = None  # None: the data has no such column
    columns: set[ColumnPath] = field(default_factory=set)
    missing_columns: set[ColumnPath] = field(default_factory=set)
    # What the scan has to tell apart: base rules, or some log-source entries of one
    units: list[CompiledRule] = field(default_factory=list)
    levels: list[_Level] = field(default_factory=list)  # nested correlations first, the rule itself last

    @property
    def always_false(self) -> bool:
        return self.timestamp is None or not self.levels[-1].possible

    @property
    def regexes(self) -> list[str]:
        return [r for c in self.base for r in c.regexes]

    def query(self, table: str = "events", match: MatchQuery | None = None) -> SQL:
        """One row per match, see :meth:`unpack` for the columns. ``match`` replaces the
        plain scan of ``table``; the engine passes one that filters by log source first."""
        return _Query(self, table, match).sql()

    def unpack(self, row: Sequence[Any]) -> tuple[Any, Any, dict[str, Any], int, int, dict[str, int]]:
        """``(window_start, window_end, group, value, event_count, events_by_rule)`` from
        a row of :meth:`query`. ``group`` maps the group-by names to their values, ``value``
        is the count that the condition is about (the highest one if several windows were
        joined), ``events_by_rule`` has the number of events for each referenced rule."""
        start, end, *rest = row
        n = len(self.rule.group_by)
        value, event_count, *per_rule = rest[n:]
        group = {name: in_utc("", ctype).read(v) for (name, ctype), v in zip(_key_types(self.levels[-1]), rest[:n], strict=True)}
        return start, end, group, value, event_count, dict(zip(self.rule.rules, per_rule or [event_count], strict=True))


# ---------------------------------------------------------------------------------
# Compiling


def compile_correlation(compiler: Compiler, tree: ResolvedCorrelation) -> CompiledCorrelation:
    """Compile a correlation, resolved by :meth:`RuleSet.resolve`, for the mapping and
    data of ``compiler``. Raises the same exceptions as :meth:`Compiler.compile`."""
    rule = tree.rule
    with odd_values(rule.title, rule.id, rule.level):
        for name in (*rule.group_by, *rule.rules):
            quote_ident(name)  # it is the name of a column of the result
        return _compile(compiler, tree)


def _compile(compiler: Compiler, tree: ResolvedCorrelation) -> CompiledCorrelation:
    out = CompiledCorrelation(tree.rule)
    rules = tree.base_rules()
    for r in rules:
        c = _compile_base(compiler, r)
        out.base.append(c)
        out.columns |= c.columns
        out.missing_columns |= c.missing_columns
    _Planner(compiler, rules, out).add_level(tree)
    out.timestamp = compiler.event_time("timespan", tree.rule.timespan, out)
    return out


def in_base_rule(rule: SigmaRule) -> str:
    """How the problems of a correlation start that are those of a rule it refers to."""
    return f"in the rule {rule.name or rule.display_id!r} it refers to"


def _compile_base(compiler: Compiler, rule: SigmaRule) -> CompiledRule:
    where = in_base_rule(rule)
    try:
        compiled = compiler.compile(rule)
    except UnsupportedFeature as e:
        raise UnsupportedFeature(e.feature, f"{where}: {e.detail}" if e.detail else where) from e
    except SigmaDuckError as e:
        raise type(e)(f"{where}: {e}") from e
    if compiled.aggregation is not None:
        raise UnsupportedFeature("correlation-of-aggregation", f"{where}: '| {compiled.aggregation.spec.text}'")
    return compiled


def _condition(rule: CorrelationRule) -> CountCondition:
    """The condition of a correlation. Raises for what can be loaded but not compiled."""
    if rule.type in METRIC_TYPES:
        raise UnsupportedFeature(f"correlation:{rule.type}")
    if isinstance(rule.condition, str):
        raise UnsupportedFeature("correlation:extended-condition", f"{rule.condition!r}, the specification only has comparisons with a number")
    everything = len(rule.rules)
    condition = rule.condition or CountCondition((("gte", everything),))  # only temporal types can omit it
    if rule.type == "temporal_ordered" and [n for n in range(1, everything + 1) if condition.holds(n)] != [everything]:
        raise UnsupportedFeature("correlation:temporal_ordered-condition", f"'{condition}', the order is only checked for all rules (gte: {everything})")
    if rule.type == "temporal_ordered" and everything > 300:  # one subquery for each, and DuckDB allows 1000 levels
        raise UnsupportedFeature("correlation:temporal_ordered-length", f"{everything} rules, the limit is 300")
    return condition


def _same_type(fields: Sequence[_Field | None]) -> list[_Field | None]:
    """Fields that are compared with each other. They keep their type, unless it differs
    between the log sources: then all are text."""
    types = {f.type.upper() for f in fields if f is not None}
    if len(types) <= 1 and types != {"JSON"}:
        return list(fields)
    return [None if f is None else replace(f, sql=_as_text(f.sql, f.type), type="VARCHAR") for f in fields]


class _Planner:
    """Finds the columns of the group-by and value fields in the events of every base
    rule, and from that the arms of each correlation in the tree."""

    def __init__(self, compiler: Compiler, rules: list[SigmaRule], out: CompiledCorrelation) -> None:
        self.compiler = compiler
        self.rules = rules  # out.base was compiled from these
        self.out = out
        self.units: dict[tuple[int, tuple[int, ...]], int] = {}

    def add_level(self, tree: ResolvedCorrelation) -> _Level:
        condition = _condition(tree.rule)
        arms: list[_Arm] = []
        for i, child in enumerate(tree.children):
            nested = None
            if isinstance(child, ResolvedCorrelation):
                nested = self.add_level(child)
                nested.each_match_once = tree.rule.type == "event_count"
                if not nested.possible:
                    continue
            arms += self.arms(tree, i, nested)
        columns = [_same_type(c) for c in zip(*(a.fields for a in arms), strict=True)]
        arms = [replace(a, fields=tuple(c[i] for c in columns)) for i, a in enumerate(arms)]
        level = _Level(tree.rule, condition, arms, f"_{len(self.out.levels) + 1}")
        self.out.levels.append(level)
        return level

    def arms(self, tree: ResolvedCorrelation, child: int, nested: _Level | None) -> list[_Arm]:
        names = [tree.field_name(n, child) for n in (*tree.rule.group_by, *tree.rule.fields)]
        keys = len(tree.rule.group_by)
        # A group-by name of the nested correlation means its key, not a field of the event
        inner = {} if nested is None else {n: _Field(f"x.k{i}", t, True) for i, (n, t) in enumerate(_key_types(nested), 1)}
        # (base rule, its log-source entries, fields), consecutive entries with the same fields together
        groups: list[tuple[int, tuple[int, ...], tuple[_Field | None, ...]]] = []
        incomplete = False
        node = tree.children[child]
        for rule in [node] if isinstance(node, SigmaRule) else node.base_rules():
            base = next(i for i, r in enumerate(self.rules) if r is rule)
            for p, part in enumerate(self.out.base[base].parts):
                fields = tuple(inner[n] if n in inner else self.column(part, n) for n in names)
                if None in fields[:keys]:
                    incomplete = True  # these events belong to no group
                elif groups and groups[-1][0] == base and groups[-1][2] == fields:
                    groups[-1] = (base, (*groups[-1][1], p), fields)
                else:
                    groups.append((base, (p,), fields))
        if nested is not None and not incomplete and len({fields for _, _, fields in groups}) == 1:
            return [_Arm(child, groups[0][2], nested=nested)]
        arms: list[_Arm] = []
        for base, parts, fields in groups:
            arms.append(_Arm(child, fields, self.unit(base, parts), tuple(a.unit for a in arms if a.unit is not None), nested))
        return arms

    def column(self, part: SourcePart, sigma_field: str) -> _Field | None:
        assert part.entry is not None
        column = self.compiler.column(self.compiler.mapping.column_for(part.entry, sigma_field), self.out)
        return None if column is None else _Field(*column)

    def unit(self, base: int, parts: tuple[int, ...]) -> int:
        """The index of a base rule, or of some of its log-source entries, in the scan."""
        if (base, parts) not in self.units:
            c = self.out.base[base]
            if len(parts) < len(c.parts):
                chosen = [c.parts[p] for p in parts]
                c = replace(c, parts=chosen, expr=_or(_and([p.condition, p.body]) for p in chosen))
            self.units[base, parts] = len(self.out.units)
            self.out.units.append(c)
        return self.units[base, parts]


def _key_types(level: _Level) -> list[tuple[str, str]]:
    """``(group-by name, type)`` of the keys of a correlation."""
    out = []
    for i, name in enumerate(level.rule.group_by):
        f = level.arms[0].fields[i] if level.arms else None
        out.append((name, "VARCHAR" if f is None else f.type))
    return out


# ---------------------------------------------------------------------------------
# SQL

_CTE_NAMES = re.compile(r"(matched|numbered|hits|chain|windows|runs|fires)(_\d+)?")


def _over(keys: Sequence[str], frame: str = "") -> str:
    partition = f"PARTITION BY {', '.join(keys)} " if keys else ""
    return f"({partition}ORDER BY t{' ' if frame else ''}{frame})"


def _select(columns: Sequence[SQL], pad: str) -> SQL:
    return SQL(f"{pad}SELECT\n", SQL.join(",\n", (SQL(pad, "  ", c) for c in columns)), "\n")


class _Query:
    """Builds the query as a chain of CTEs, for each correlation in the tree:

    ``hits``     the events in its groups: time ``t``, keys ``k1``.., value ``v`` and one
                 flag per rule ``r1``..; in the general form also the event's number ``e``,
                 and an ``id`` of what is counted if that is not only events
    ``chain``    (temporal_ordered) hits with the start of the latest chain that ends there
    ``windows``  hits with the window that ends there: its first event, its count ``n``
                 and whether the condition ``holds``
    ``runs``     the events in satisfying windows, numbered by match
    ``fires``    (nested correlations) the events that they stand for, or with the number
                 of the ``match``, those at which each match first held
    """

    def __init__(self, compiled: CompiledCorrelation, table: str, match: MatchQuery | None) -> None:
        self.c = compiled
        self.table = table
        self.match = match
        self.top = compiled.levels[-1]
        # No arm refers to a nested correlation that can never match
        needed = [self.top]
        for level in needed:
            needed += [a.nested for a in level.arms if a.nested is not None and a.nested not in needed]
        self.levels = [v for v in compiled.levels if v in needed]
        used = {u for v in self.levels for a in v.arms for u in (a.unit, *a.after) if u is not None}
        self.units = {u: compiled.units[u] for u in sorted(used)}
        self.unit_flags = {u: f"m{i}" for i, u in enumerate(self.units, 1)}
        # Usually an event has the same keys and value whichever rule it matches, so it
        # belongs to one group and the scan yields the hits directly.
        self.direct = len(self.levels) == 1 and len({a.fields for a in self.top.arms}) <= 1
        self.prefix = "sigmaduck_" if _CTE_NAMES.fullmatch(table.lower()) else ""
        self.columns: dict[str, str] = {}  # general form: expression -> column of "numbered"
        self.ctes: list[SQL] = []

    def sql(self) -> SQL:
        if self.direct:
            self.add_direct_hits()
        else:
            self.add_numbered_events()
        for level in self.levels:
            if not self.direct:
                self.add_hits(level)
            self.add_windows(level)
            if level is self.top or level.each_match_once:
                self.add_runs(level)
            if level is not self.top:
                self.add_fires(level)
        return SQL("WITH ", SQL.join(",\n", self.ctes), "\n", self.result())

    def name(self, cte: str, level: _Level | None = None) -> str:
        return self.prefix + cte + ("" if level is None or level is self.top else level.suffix)

    def add(self, name: str, body: SQL, materialized: bool = False) -> None:
        self.ctes.append(SQL(f"{name} AS {'MATERIALIZED ' if materialized else ''}(\n", body, "\n)"))

    # -- the scan ----------------------------------------------------------------------

    def scan(self, columns: Callable[[dict[int, SQL]], list[SQL]], flags: list[str], required: list[str]) -> SQL:
        """Events that match any unit and have a time. ``columns`` gets a boolean expression
        for each unit and returns the select list, in which ``flags`` are the names of these
        booleans; the ``required`` columns must not be NULL."""
        units = list(self.units.values())
        conditions = [f"t {TIME_RANGE}", *(f"{c} IS NOT NULL" for c in required)]
        matches = [TRUE] * len(units)
        if not units:
            source = SQL(f"{quote_ident(self.table)}\n    WHERE FALSE")
        elif self.match is not None:
            source = SQL("(\n", self.match(units, self.table), "\n    )")
            if len(units) > 1:
                matches = [SQL(f"{quote_ident(HIT_COLUMN)}[{i}] IS NOT NULL") for i in range(1, len(units) + 1)]
        elif len(units) == 1:
            source = SQL(f"{quote_ident(self.table)}\n    WHERE ", render(units[0].expr, indent=2))
        else:
            source = SQL(quote_ident(self.table))
            matches = [_parenthesized(u.expr) for u in units]
            conditions.insert(0, f"({' OR '.join(flags)})")
        # The filter is one level up: a data column could have the name of one of ours
        return SQL(
            "  SELECT *\n  FROM (\n",
            _select(columns(dict(zip(self.units, matches, strict=True))), "    "),
            "    FROM ",
            source,
            "\n  )\n  WHERE ",
            " AND ".join(conditions),
        )

    @property
    def time(self) -> SQL:
        return SQL(self.c.timestamp if self.c.timestamp is not None else "CAST(NULL AS TIMESTAMP)", " AS t")

    def add_direct_hits(self) -> None:
        level = self.top
        unit_of = {a.child: a.unit for a in level.arms}
        fields = level.arms[0].fields if level.arms else (None,) * (len(level.keys) + len(level.rule.fields))

        def columns(matches: dict[int, SQL]) -> list[SQL]:
            out = [self.time, *self.fields(level, fields)]
            if len(level.flags) > 1 or level.rule.type.startswith("temporal"):
                for i, flag in enumerate(level.flags):
                    unit = unit_of.get(i)
                    out.append(SQL(FALSE if unit is None else matches[unit], f" AS {flag}"))
            return out

        self.add(self.name("hits"), self.scan(columns, level.flags, level.keys))

    def add_numbered_events(self) -> None:
        """The general form: an event can be in several groups, or be the last event of a
        nested correlation. It gets a number, so that it can be found again."""
        for level in self.levels:
            for f in (f for a in level.arms for f in a.fields if f is not None and not f.nested):
                self.columns.setdefault(f.sql, f"c{len(self.columns) + 1}")

        def columns(matches: dict[int, SQL]) -> list[SQL]:
            named = [SQL(m, f" AS {self.unit_flags[u]}") for u, m in matches.items()]
            return [self.time, *named, *(SQL(f"{sql} AS {name}") for sql, name in self.columns.items())]

        self.add(self.name("matched"), self.scan(columns, list(self.unit_flags.values()), []), materialized=True)
        # A step of its own: numbering rows within the scan would make it single-threaded
        self.add(self.name("numbered"), SQL(f"  SELECT row_number() OVER () AS e, * FROM {self.name('matched')}"), materialized=True)

    def fields(self, level: _Level, fields: Sequence[_Field | None]) -> list[SQL]:
        """Select list for the keys, and for the value: a single field, or a tuple that
        is NULL if any of its fields is."""
        exprs = ["CAST(NULL AS VARCHAR)" if f is None else self.columns.get(f.sql, f.sql) for f in fields]
        n = len(level.keys)
        out = [SQL(f"{e} AS {k}") for e, k in zip(exprs, level.keys, strict=False)]
        if level.rule.fields:
            values = exprs[n:]
            if None in fields[n:]:
                value = "NULL"
            elif len(values) == 1:
                value = values[0]
            else:
                value = f"CASE WHEN {' AND '.join(f'{v} IS NOT NULL' for v in values)} THEN ({', '.join(values)}) END"
            out.append(SQL(f"{value} AS v"))
        return out

    def add_hits(self, level: _Level) -> None:
        selects: list[SQL] = []
        for arm in level.arms:
            columns = SQL.join(", ", self.fields(level, arm.fields))
            conditions = [self.unit_flags[arm.unit]] if arm.unit is not None else []
            conditions += [f"NOT {self.unit_flags[u]}" for u in arm.after]
            source = self.name("numbered")
            if arm.nested is not None:
                source = f"{self.name('fires', arm.nested)} AS x JOIN {source} USING (e)"
            where = f" WHERE {' AND '.join(conditions)}" if conditions else ""
            start = f"    SELECT e, {'t' if arm.nested is None else 'x.t'}, {arm.child + 1} AS i"
            if level.counts_matches:  # events have positive numbers, matches negative ones
                start += f", {'e' if arm.nested is None else f'-({len(level.flags)} * match + {arm.child + 1})'} AS id"
            selects.append(SQL(start, ", " if columns.fragments else "", columns, f" FROM {source}{where}"))
        extra = ["v"] if level.rule.fields else ["id"] if level.counts_matches else []
        group = ", ".join(["e", "t", *level.keys, *extra])
        flags = ", ".join(f"bool_or(i = {i}) AS {flag}" for i, flag in enumerate(level.flags, 1))
        where = f"\n  WHERE {' AND '.join(f'{k} IS NOT NULL' for k in level.keys)}" if level.keys else ""
        body = SQL(f"  SELECT {group}, {flags}\n  FROM (\n", SQL.join("\n    UNION ALL\n", selects), f"\n  ){where}\n  GROUP BY {group}")
        # Read once, but without MATERIALIZED, DuckDB 1 is a few percent slower on nested correlations
        self.add(self.name("hits", level), body, materialized=True)

    # -- windows -----------------------------------------------------------------------

    def add_windows(self, level: _Level) -> None:
        rule, source = level.rule, self.name("hits", level)
        first = "min(t) OVER w"
        count: str | SQL
        if rule.type == "event_count":
            count = f"count({'DISTINCT id' if level.counts_matches else '*'}) OVER w"
        elif rule.type == "value_count":
            count = "count(DISTINCT v) OVER w"
        elif rule.type == "temporal":
            count = sum_of([SQL(f"CAST(bool_or({r}) OVER w AS INTEGER)") for r in level.flags])
        else:
            source = self.add_chain(level)
            count = str(len(rule.rules))
            first = "min(t) FILTER (WHERE r1) OVER w"
        later = ""
        if rule.type == "temporal_ordered":
            holds = SQL("coalesce(chain_t >= t - span, FALSE)")
        else:
            holds = SQL.join(" AND ", (SQL(f"n {OPERATORS[op]} ", Param(v)) for op, v in level.condition.comparisons))
            outcomes = level.condition.outcomes(*count_range(rule.type, len(rule.rules)))
            if outcomes != sorted(outcomes):  # a further event can make the condition false: wait for the full window
                later = f",\n      min(t) OVER {_over(level.keys, 'RANGE BETWEEN INTERVAL 1 MICROSECOND FOLLOWING AND UNBOUNDED FOLLOWING')} AS next_t"
                holds = SQL(holds, " AND (next_t IS NULL OR next_t > first_t + span)")
        self.add(
            self.name("windows", level),
            SQL(
                "  SELECT *, ",
                holds,
                " AS holds\n  FROM (\n    SELECT *,\n      ",
                count,
                f" AS n,\n      {first} AS first_t{later}\n    FROM (SELECT *, to_seconds(",
                Param(rule.timespan_seconds),
                f") AS span FROM {source})\n    WINDOW w AS {_over(level.keys, 'RANGE BETWEEN span PRECEDING AND CURRENT ROW')}\n  )",
            ),
        )

    def add_chain(self, level: _Level) -> str:
        """temporal_ordered: ``chain_t`` of an event that matches the last rule is the
        latest time at which a chain (one event per rule, in order) that ends there can
        begin. It is found step by step: what holds for rule i-1 before the event."""
        steps = len(level.flags)
        earlier = _over(level.keys, "RANGE BETWEEN UNBOUNDED PRECEDING AND CURRENT ROW EXCLUDE CURRENT ROW")
        sql = f"{'  ' * (steps + 1)}SELECT *, CASE WHEN r1 THEN t END AS s1 FROM {self.name('hits', level)}"
        for i in range(2, steps + 1):
            pad = "  " * (steps - i + 2)
            sql = f"{pad}SELECT *, CASE WHEN r{i} THEN max(s{i - 1}) OVER {earlier} END AS s{i}\n{pad}FROM (\n{sql}\n{pad})"
        self.add(self.name("chain", level), SQL(f"  SELECT *, s{steps} AS chain_t\n  FROM (\n{sql}\n  )"))
        return self.name("chain", level)

    def add_runs(self, level: _Level) -> None:
        """Events in satisfying windows, and ``run``, the number of the match. ``cover_t``
        is the earliest start of the satisfying windows that end at the event or later: it
        is in one of them if that is not after the event, and the previous event is in
        the same one if it is not after that either."""
        frame = "RANGE BETWEEN CURRENT ROW AND UNBOUNDED FOLLOWING"
        self.add(
            self.name("runs", level),
            SQL(f"""\
  SELECT *, sum(opens) OVER {_over(level.keys, "RANGE UNBOUNDED PRECEDING")} AS run
  FROM (
    SELECT *, CASE WHEN lag(t) OVER {_over(level.keys)} >= cover_t THEN 0 ELSE 1 END AS opens
    FROM (
      SELECT *, min(first_t) FILTER (WHERE holds) OVER {_over(level.keys, frame)} AS cover_t
      FROM {self.name("windows", level)}
    )
    WHERE cover_t <= t
  )"""),
        )

    def add_fires(self, level: _Level) -> None:
        columns = ", ".join(["e", "t", *level.keys])
        body = f"  SELECT {columns}\n  FROM {self.name('windows', level)}\n  WHERE holds"
        if level.each_match_once:
            one = ", ".join([*level.keys, "run"])
            body = f"""\
  SELECT {columns}, dense_rank() OVER (ORDER BY {one}) AS match
  FROM (SELECT *, min(t) OVER (PARTITION BY {one}) AS held_t FROM {self.name("runs", level)} WHERE holds)
  WHERE t = held_t"""
        self.add(self.name("fires", level), SQL(body))

    def result(self) -> SQL:
        rule = self.c.rule
        events = "count(*)"
        if self.top.counts_matches:
            events = "count(DISTINCT id)"
        elif rule.fields and not self.direct:  # an event with several values has several rows
            events = "count(DISTINCT e)"
        columns = ["min(t) AS window_start", "max(t) AS window_end"]
        columns += [f"{in_utc(k, ctype).sql} AS {quote_ident(name)}" for k, (name, ctype) in zip(self.top.keys, _key_types(self.top), strict=True)]
        columns += ["max(n) FILTER (WHERE holds) AS value", f"{events} AS event_count"]
        if len(rule.rules) > 1:
            columns += [f"{events} FILTER (WHERE {r}) AS {quote_ident(name)}" for r, name in zip(self.top.flags, rule.rules, strict=True)]
        order = ", ".join(str(i) for i in (1, *range(3, 3 + len(rule.group_by))))
        group = ", ".join([*self.top.keys, "run"])
        return SQL(_select([SQL(c) for c in columns], ""), f"FROM {self.name('runs')}\nGROUP BY {group}\nORDER BY {order}")
