"""Compile a :class:`~sigmaduck.rule.SigmaRule` into a DuckDB boolean expression.

Semantics (see README "Matching semantics"):

* String comparisons are case-insensitive (``ILIKE``) unless ``|cased`` is used.
  Every string match is expressed as a LIKE pattern with ``\\`` as escape character,
  so ``%`` and ``_`` in rule values are always literal.
* Regular expressions (``|re``) are case-sensitive unless ``|re|i``; they use
  DuckDB's RE2 engine and are unanchored (``regexp_matches``).
* A detection item never evaluates to SQL NULL: each item is wrapped in
  ``coalesce(..., FALSE)``, so ``not selection`` matches events where the field is
  missing/NULL -- the usual Sigma backend behaviour.
* Every rule value is passed as a bound parameter, never spliced into the SQL text.
* A legacy aggregation (``selection | count(field) by group > 10``) becomes a
  ``GROUP BY`` / ``HAVING`` query over the matching events, with fixed time windows
  when the rule has a ``timeframe`` (see :meth:`CompiledRule.aggregate_query`).
"""

from __future__ import annotations

import ipaddress
import re
from collections.abc import Callable, Iterable, Iterator, Sequence
from contextlib import contextmanager
from dataclasses import dataclass, field
from typing import Any, Protocol

from .condition import Aggregation, And, CondNode, Ident, Not, OfPattern, Or, parse_rule_condition
from .errors import MappingError, RuleParseError, SigmaDuckError, UnsupportedFeature
from .mapping import IDENTITY, ColumnPath, FieldMapping, SourceMapping
from .rule import AllOf, AnyOf, DetectionItem, Scalar, SearchNode, SigmaRule, parse_timeframe
from .sql import FALSE, SQL, TRUE, Param, check_bindable, column_ref, quote_ident
from .utc import in_utc
from .values import SigmaString, Wildcard, b64, b64_offsets, encode_text

# ---------------------------------------------------------------------------------
# Schema


class Schema(Protocol):
    """What the compiler needs to know about the data. ``None`` type = column absent."""

    def column_type(self, path: ColumnPath) -> str | None: ...

    def string_columns(self) -> list[ColumnPath]: ...


class LogSourceNotMapped(SigmaDuckError):
    """The mapping has no entry for the rule's log source (rule is skipped, not broken)."""


_NUMERIC_PREFIXES = (
    "TINYINT",
    "SMALLINT",
    "INTEGER",
    "BIGINT",
    "HUGEINT",
    "UTINYINT",
    "USMALLINT",
    "UINTEGER",
    "UBIGINT",
    "UHUGEINT",
    "FLOAT",
    "DOUBLE",
    "DECIMAL",
    "REAL",
)
_INT_RE = re.compile(r"^-?\d+$")
_NUM_RE = re.compile(r"^-?(\d+\.?\d*|\.\d+)([eE][-+]?\d+)?$")


def _as_text(col: str, ctype: str) -> str:
    """Column as VARCHAR for string matching.

    JSON-typed columns (DuckDB's read_json picks JSON when a key has mixed types
    across records) are unwrapped with json_extract_string so the JSON string
    ``"abc"`` compares as ``abc``, not with its quotes.

    Times with a time zone are in UTC, or the text would depend on the machine.
    """
    t = ctype.upper()
    if t == "VARCHAR":
        return col
    if t == "JSON":
        return f"json_extract_string({col}, '$')"
    return f"CAST({in_utc(col, ctype).sql} AS VARCHAR)"


def _is_type(ctype: str, prefixes: tuple[str, ...]) -> bool:
    return ctype.upper().startswith(prefixes) and not ctype.endswith("]")  # INTEGER[] is a list


def _is_numeric_type(t: str | None) -> bool:
    return t is not None and _is_type(t, _NUMERIC_PREFIXES)


def _number_param(n: int | float, ctype: str) -> Param:
    """A number to compare a column with. DuckDB converts an integer to the type of a DECIMAL
    column, which is an error if it has no room for so many digits."""
    decimal = re.match(r"DECIMAL\(\d+,(\d+)\)", ctype, re.IGNORECASE)
    too_long = decimal is not None and abs(n) >= 10 ** (38 - int(decimal[1]))
    param = Param(n)
    return Param(float(n)) if too_long else param


def sum_of(terms: Sequence[SQL]) -> SQL:
    """``a + b + ...``, in groups: a sum is as deep as it is long, and DuckDB rejects
    expressions with more than 1000 levels."""
    while len(terms) > 100:
        terms = [SQL("(", SQL.join(" + ", terms[i : i + 100]), ")") for i in range(0, len(terms), 100)]
    return SQL.join(" + ", terms)


# ---------------------------------------------------------------------------------
# Boolean expression tree (lets us fold constants and pretty-print)


@dataclass(frozen=True)
class _Leaf:
    sql: SQL
    nullable: bool = True  # can evaluate to SQL NULL (e.g. ILIKE on a NULL column)
    # For plain string matches: (column expression, value, cased). Lets ORed matches on
    # the same column be merged into one regular expression.
    like: tuple[str, SigmaString, bool] | None = None


@dataclass(frozen=True)
class _Op:
    op: str  # "AND" | "OR"
    children: tuple[_Expr, ...]


@dataclass(frozen=True)
class _Not:
    child: _Expr


@dataclass(frozen=True)
class _Coalesce:
    """``coalesce(child, FALSE)``: maps SQL NULL (missing value) to FALSE."""

    child: _Expr


_Expr = _Leaf | _Op | _Not | _Coalesce
_TRUE = _Leaf(TRUE, nullable=False)
_FALSE = _Leaf(FALSE, nullable=False)


def _nullable(e: _Expr) -> bool:
    if isinstance(e, _Leaf):
        return e.nullable
    if isinstance(e, _Coalesce):
        return False
    if isinstance(e, _Not):
        return _nullable(e.child)
    return any(_nullable(c) for c in e.children)


def _coalesce(e: _Expr) -> _Expr:
    return _Coalesce(e) if _nullable(e) else e


def _and(children: Iterable[_Expr]) -> _Expr:
    return _bool("AND", children)


def _or(children: Iterable[_Expr]) -> _Expr:
    return _bool("OR", children)


def _bool(op: str, children: Iterable[_Expr]) -> _Expr:
    absorbing, neutral = (_FALSE, _TRUE) if op == "AND" else (_TRUE, _FALSE)
    flat: list[_Expr] = []
    for c in children:
        if c == absorbing:
            return absorbing
        if c == neutral:
            continue
        if isinstance(c, _Op) and c.op == op:
            flat.extend(c.children)
        else:
            flat.append(c)
    if not flat:
        return neutral
    if len(flat) == 1:
        return flat[0]
    return _Op(op, tuple(flat))


def _not(child: _Expr) -> _Expr:
    if child == _TRUE:
        return _FALSE
    if child == _FALSE:
        return _TRUE
    if isinstance(child, _Not):
        return child.child
    return _Not(child)


def render(expr: _Expr, indent: int = 0, width: int = 100) -> SQL:
    """Render an expression; short sub-expressions stay on one line."""
    flat = _render_flat(expr)
    if len(flat.inline()) + indent <= width or isinstance(expr, _Leaf):
        return flat
    pad = "  " * (indent + 1)
    if isinstance(expr, _Not):
        return SQL("NOT (\n", pad, render(expr.child, indent + 1, width), "\n", "  " * indent, ")")
    if isinstance(expr, _Coalesce):
        return SQL("coalesce(\n", pad, render(expr.child, indent + 1, width), ",\n", pad, "FALSE\n", "  " * indent, ")")
    parts: list[SQL] = []
    for i, c in enumerate(expr.children):
        prefix = "" if i == 0 else f"{expr.op} "
        parts.append(SQL(pad, prefix, render(c, indent + 1, width)))
    return SQL("(\n", SQL.join("\n", parts), "\n", "  " * indent, ")")


def _render_flat(expr: _Expr) -> SQL:
    if isinstance(expr, _Leaf):
        return expr.sql
    if isinstance(expr, _Not):
        inner = _render_flat(expr.child)
        return SQL("NOT ", inner if isinstance(expr.child, _Op) else SQL("(", inner, ")"))
    if isinstance(expr, _Coalesce):
        return SQL("coalesce(", _render_flat(expr.child), ", FALSE)")
    return SQL("(", SQL.join(f" {expr.op} ", (_render_flat(c) for c in expr.children)), ")")


# ---------------------------------------------------------------------------------
# Values after modifier processing


@dataclass(frozen=True)
class _Str:
    s: SigmaString
    cased: bool


@dataclass(frozen=True)
class _Encoded:  # bytes awaiting base64
    data: bytes


_V = Scalar | _Str | _Encoded

_TYPE_MODIFIERS = {"re", "cidr", "exists", "gt", "gte", "lt", "lte", "fieldref", "minute", "hour", "day", "week", "month", "year"}
_TIME_PARTS = ("minute", "hour", "day", "week", "month", "year")
_CMP_OPS = {"gt": ">", "gte": ">=", "lt": "<", "lte": "<="}
_ENCODINGS = ("utf16le", "wide", "utf16be", "utf16")
_PLACEHOLDER_RE = re.compile(r"(?<!\\)%(\w+)%")


@dataclass(frozen=True)
class AggregateColumns:
    """Where one log-source branch of an aggregation rule finds the group-by field and
    the aggregated field: ``(quoted column reference, DuckDB type)``, or None when the
    rule has no such field or the data has no such column."""

    group: tuple[str, str] | None = None
    value: tuple[str, str] | None = None


@dataclass(frozen=True)
class SourcePart:
    """One log-source branch of a compiled rule: the rule matches an event when, for
    some part, both ``condition`` (the mapping's log-source condition) and ``body``
    (the rule's own detection logic, with that source's field names) are true."""

    source: str
    condition: _Expr
    body: _Expr
    aggregate: AggregateColumns | None = None  # aggregation rules only
    entry: SourceMapping | None = None  # the mapping's log-source entry

    def condition_sql(self) -> SQL:
        return _render_flat(_coalesce(self.condition))

    def body_sql(self) -> SQL:
        return _render_flat(self.body)


@dataclass(frozen=True)
class CompiledAggregation:
    """The aggregation of a compiled rule. ``timeframe`` is in seconds; ``timestamp``
    is the event time as a UTC ``TIMESTAMP`` expression (both only with a timeframe).
    ``group_type`` is the DuckDB type of the group-by value."""

    spec: Aggregation
    timeframe: int | None = None
    timestamp: SQL | None = None
    group_type: str = "VARCHAR"

    def unpack(self, row: Sequence[Any]) -> tuple[Any, Any, dict[str, Any], Any, Any]:
        """``(window_start, window_end, group, value, event_count)`` from a row of
        :meth:`CompiledRule.aggregate_query`; ``group`` maps the Sigma group-by field
        to its value (empty without ``by``), the window is None without a timeframe."""
        start = end = None
        i = 0
        if self.timeframe is not None:
            start, end, i = row[0], row[1], 2
        group: dict[str, Any] = {}
        if self.spec.group_by is not None:
            group[self.spec.group_by] = in_utc("", self.group_type).read(row[i])
            i += 1
        return start, end, group, row[i], row[i + 1]


# Internal column names (prefixed so they cannot clash with columns of the data): the
# rules that matched a row, then those of the aggregation query.
HIT_COLUMN = "__sigmaduck_rule_hits"
TIME_COLUMN = "__sigmaduck_time"
WINDOW_COLUMN = "__sigmaduck_window"
GROUP_COLUMN = "__sigmaduck_group"
VALUE_COLUMN = "__sigmaduck_value"
PART_FLAG = "__sigmaduck_part_{}"
# Time windows are consecutive intervals of length `timeframe`, counted from the Unix epoch.
EPOCH = "TIMESTAMP '1970-01-01 00:00:00'"
# Events with other times are left out: DuckDB cannot calculate with times close to the ends
# of its own range (290309 BC to 294247), and Python has none outside these years.
TIME_RANGE = "BETWEEN TIMESTAMP '0001-01-01' AND TIMESTAMP '9999-12-31 23:59:59.999999'"


class ColumnUse(Protocol):
    """Collects the columns that a compiled rule refers to."""

    columns: set[ColumnPath]  # that the rule or the mapping names
    missing_columns: set[ColumnPath]  # not in the data


@dataclass
class CompiledRule:
    rule: SigmaRule
    expr: _Expr
    parts: list[SourcePart] = field(default_factory=list)
    columns: set[ColumnPath] = field(default_factory=set)
    missing_columns: set[ColumnPath] = field(default_factory=set)
    sources: list[str] = field(default_factory=list)
    regexes: list[str] = field(default_factory=list)  # patterns as passed to regexp_matches
    aggregation: CompiledAggregation | None = None

    @property
    def where(self) -> SQL:
        return render(self.expr)

    def where_flat(self) -> SQL:
        return _render_flat(self.expr)

    @property
    def always_false(self) -> bool:
        return self.expr == _FALSE

    def query(self, table: str = "events") -> SQL:
        """The rule as one query: the matching events, or for an aggregation rule the
        groups that satisfy the aggregation (:meth:`aggregate_query`)."""
        if self.aggregation is not None:
            return self.aggregate_query(table)
        return SQL(f"SELECT *\nFROM {quote_ident(table)}\nWHERE ", self.where)

    def aggregate_query(self, table: str = "events", rows: SQL | None = None) -> SQL:
        """``GROUP BY`` / ``HAVING`` query for an aggregation rule, one row per group
        (and time window) that satisfies the condition. Columns: ``window_start`` and
        ``window_end`` (only with a timeframe), the group-by value (named after the
        Sigma field), ``value`` (the aggregate) and ``event_count``.

        ``rows`` replaces the relation of matching events (by default
        ``SELECT * FROM table WHERE <rule>``) and must keep every column of the data;
        the engine passes a version pre-filtered by log source.

        * Events whose group-by value is NULL (or with a timeframe, whose timestamp is
          NULL, not parseable or outside the years 1 to 9999) are not counted; a group
          exists only if events match.
        * ``count(field)`` counts distinct non-NULL values; values compare exactly.
        * With a timeframe, windows are fixed: ``[start, start + timeframe)``, with
          starts at multiples of the timeframe since 1970-01-01 00:00 UTC.
        * An event that matches several log-source entries counts once, with the
          field names of the first matching entry.
        """
        a = self.aggregation
        if a is None:
            raise ValueError(f"{self.rule.display_id}: not an aggregation rule")
        spec = a.spec
        need_flags = False

        def choose(exprs: list[SQL], null_type: str) -> SQL:
            """One expression for all parts: CASE on the part flags if they differ."""
            nonlocal need_flags
            if not exprs or all(e == exprs[0] for e in exprs):
                e = exprs[0] if exprs else _NULL
                return SQL(f"CAST(NULL AS {null_type})") if e == _NULL else e
            need_flags = True
            whens = [SQL(f"WHEN {quote_ident(PART_FLAG.format(i))} THEN ", e) for i, e in enumerate(exprs[:-1])]
            return SQL("CASE ", SQL.join(" ", whens), " ELSE ", exprs[-1], " END")

        aggs = [p.aggregate or AggregateColumns() for p in self.parts]
        cols: list[SQL] = []
        keys: list[str] = []
        if a.timeframe is not None:
            ts = a.timestamp if a.timestamp is not None else SQL("CAST(NULL AS TIMESTAMP)")
            cols.append(SQL(ts, f" AS {quote_ident(TIME_COLUMN)}"))
            keys.append(quote_ident(WINDOW_COLUMN))
        if spec.group_by is not None:
            group = choose(_aggregate_exprs([x.group for x in aggs], numeric=False), "VARCHAR")
            cols.append(SQL(group, f" AS {quote_ident(GROUP_COLUMN)}"))
            keys.append(quote_ident(GROUP_COLUMN))
        numeric = spec.function != "count"
        if spec.field is not None:
            value = choose(_aggregate_exprs([x.value for x in aggs], numeric=numeric), "DOUBLE" if numeric else "VARCHAR")
            cols.append(SQL(value, f" AS {quote_ident(VALUE_COLUMN)}"))

        # Nesting, innermost first: matching events, part flags (only if a CASE needs
        # them), the projection above, the window of the event time, then the aggregate.
        depth = 1 + bool(cols) + need_flags + (a.timeframe is not None)
        pad = "  " * depth
        rel = SQL(pad, rows) if rows is not None else SQL(f"{pad}SELECT *\n{pad}FROM {quote_ident(table)}\n{pad}WHERE ", render(self.expr, indent=depth))
        if need_flags:
            depth -= 1
            pad = "  " * depth
            flags = [SQL(_parenthesized(_and([p.condition, p.body])), f" AS {quote_ident(PART_FLAG.format(i))}") for i, p in enumerate(self.parts[:-1])]
            rel = SQL(f"{pad}SELECT *, ", SQL.join(", ", flags), f"\n{pad}FROM (\n", rel, f"\n{pad})")
        if cols:
            depth -= 1
            pad = "  " * depth
            rel = SQL(f"{pad}SELECT\n", SQL.join(",\n", (SQL(pad, "  ", c) for c in cols)), f"\n{pad}FROM (\n", rel, f"\n{pad})")
        if a.timeframe is not None:
            depth -= 1
            pad = "  " * depth
            t = quote_ident(TIME_COLUMN)
            # CASE makes sure that the window is only calculated for these times
            window = SQL(f"CASE WHEN {t} {TIME_RANGE} THEN time_bucket(to_seconds(", Param(a.timeframe), f"), {t}, {EPOCH}) END")
            rel = SQL(f"{pad}SELECT *, ", window, f" AS {quote_ident(WINDOW_COLUMN)}\n{pad}FROM (\n", rel, f"\n{pad})")

        v = quote_ident(VALUE_COLUMN)
        agg = "count(*)" if spec.field is None else f"count(DISTINCT {v})" if spec.function == "count" else f"{spec.function}({v})"
        select: list[SQL] = []
        if a.timeframe is not None:
            w = quote_ident(WINDOW_COLUMN)
            select += [SQL(f"{w} AS window_start"), SQL(f"{w} + to_seconds(", Param(a.timeframe), ") AS window_end")]
        if spec.group_by is not None:
            select.append(SQL(f"{in_utc(quote_ident(GROUP_COLUMN), a.group_type).sql} AS {quote_ident(spec.group_by)}"))
        select += [SQL(f"{agg} AS value"), SQL("count(*) AS event_count")]
        out = SQL("SELECT\n", SQL.join(",\n", (SQL("  ", s) for s in select)), "\nFROM (\n", rel, "\n)")
        having = SQL(f"{agg} {spec.op} ", Param(spec.value))
        if not keys:  # one global group, which must not exist without events
            return SQL(out, "\nHAVING count(*) > 0 AND ", having)
        return SQL(
            out,
            "\nWHERE ",
            " AND ".join(f"{k} IS NOT NULL" for k in keys),
            "\nGROUP BY ",
            ", ".join(keys),
            "\nHAVING ",
            having,
            "\nORDER BY ",
            ", ".join(keys),
        )


_NULL = SQL("NULL")


def _parenthesized(expr: _Expr) -> SQL:
    flat = _render_flat(expr)
    return flat if isinstance(expr, _Op) else SQL("(", flat, ")")


def _value_type(cols: Iterable[tuple[str, str] | None]) -> str:
    """The type for the values of a field: that of its columns, or text if they disagree."""
    types = {c[1].upper(): c[1] for c in cols if c is not None}
    return next(iter(types.values())) if len(types) == 1 and "JSON" not in types else "VARCHAR"


def _aggregate_exprs(cols: Sequence[tuple[str, str] | None], numeric: bool) -> list[SQL]:
    """Per-part expressions for a group-by or aggregated field. Numeric aggregates
    (sum/min/max/avg) read the field as DOUBLE (text that is not a number is NULL).
    Otherwise all values have the :func:`_value_type`."""
    text = _value_type(cols) == "VARCHAR"
    out: list[SQL] = []
    for c in cols:
        if c is None:
            out.append(_NULL)
            continue
        col, ctype = c
        if numeric:
            out.append(SQL(f"TRY_CAST({col if _is_numeric_type(ctype) else _as_text(col, ctype)} AS DOUBLE)"))
        elif text:
            out.append(SQL(_as_text(col, ctype)))
        else:
            out.append(SQL(col))
    return out


# Text that ends in a time with a UTC designator or offset ("...T10:00:00Z",
# "...10:00:00.5+02:00") is parsed as TIMESTAMPTZ and converted to UTC; other text is
# cast to TIMESTAMP and taken as UTC. (A plain cast to TIMESTAMP drops an offset, and a
# cast to TIMESTAMPTZ reads text without one in the session's local time zone.)
_TZ_SUFFIX_RE = r"\d:\d\d(:\d\d(\.\d+)?)?([zZ]|[+-]\d\d(:?\d\d)?)$"


def _timestamp_expr(col: str, ctype: str) -> SQL:
    """The event time as a UTC ``TIMESTAMP``, for time windows."""
    t = ctype.upper()
    if t == "TIMESTAMP":
        return SQL(col)
    if t == "TIMESTAMP WITH TIME ZONE":
        return SQL(f"timezone('UTC', {col})")
    if t in ("TIMESTAMP_S", "TIMESTAMP_MS", "TIMESTAMP_NS", "DATE"):
        return SQL(f"TRY_CAST({col} AS TIMESTAMP)")  # NULL if it is out of range
    if t in ("VARCHAR", "JSON"):
        text = _as_text(col, ctype)
        return SQL(
            f"CASE WHEN regexp_matches({text}, ",
            Param(_TZ_SUFFIX_RE),
            f") THEN timezone('UTC', TRY_CAST({text} AS TIMESTAMPTZ)) ELSE TRY_CAST({text} AS TIMESTAMP) END",
        )
    raise MappingError(f"timestamp column {col} has type {ctype}; expected TIMESTAMP, DATE or ISO 8601 text")


@contextmanager
def odd_values(*output: str | None) -> Iterator[None]:
    """Makes what Python raises for an odd value an error of the rule that has it:
    ``ValueError`` for text that is not valid Unicode, a name that SQL cannot quote or a
    number with thousands of digits, ``RecursionError`` for hundreds of nested
    parentheses. ``output`` is text of the rule that is not in the SQL, but in the output."""
    try:
        for text in output:
            check_bindable(text)
        yield
    except (ValueError, RecursionError) as e:
        raise RuleParseError(str(e)) from e


class Compiler:
    def __init__(
        self,
        mapping: FieldMapping = IDENTITY,
        schema: Schema | None = None,
        keyword_fields: Sequence[ColumnPath] | None = None,
        merge_regex: bool = True,
    ) -> None:
        """``merge_regex``: compile two or more ORed string matches on the same column
        into one RE2 alternation instead of separate (I)LIKE tests (much faster for
        rules with long value lists; see README)."""
        self.merge_regex = merge_regex
        self.mapping = mapping
        self.schema = schema
        self._keyword_fields = keyword_fields if keyword_fields is not None else mapping.keyword_fields

    # -- public ----------------------------------------------------------------------

    def compile(self, rule: SigmaRule) -> CompiledRule:
        with odd_values(rule.title, rule.id, rule.level):
            return self._compile(rule)

    def _compile(self, rule: SigmaRule) -> CompiledRule:
        idents = list(rule.detections)
        conds = [parse_rule_condition(c, idents) for c in rule.conditions]
        aggs = [c.aggregation for c in conds if c.aggregation is not None]
        if aggs and len(conds) > 1:
            raise UnsupportedFeature("aggregation-in-condition-list")
        spec = aggs[0] if aggs else None
        if spec is not None:  # only used later, by the aggregation query
            check_bindable(spec.value)
            if spec.group_by is not None:
                quote_ident(spec.group_by)
        sources = self.mapping.sources_for(rule.logsource)
        if not sources:
            raise LogSourceNotMapped(f"no mapping for log source {rule.logsource} in mapping {self.mapping.name!r}")
        out = CompiledRule(rule=rule, expr=_FALSE)
        timeframe, timestamp = self._timeframe(rule, out) if spec is not None else (None, None)
        per_source: list[_Expr] = []
        for src in sources:
            ctx = _Ctx(self, src, out)
            body = _or(ctx.condition(c.search, rule) for c in conds)
            cond = _TRUE if src.conditions is None else ctx.search(src.conditions)
            matched = _and([cond, body])
            cols = None
            if spec is not None:
                cols = ctx.aggregate_columns(spec)
                if (spec.group_by is not None and cols.group is None) or (timeframe is not None and timestamp is None):
                    matched = _FALSE  # no group-by value or no event time: never part of a group
            if matched != _FALSE:
                out.parts.append(SourcePart(src.name, cond, body, cols, src))
            per_source.append(matched)
            out.sources.append(src.name)
        out.expr = _or(per_source)
        if spec is not None:
            group_type = _value_type(p.aggregate.group for p in out.parts if p.aggregate is not None)
            out.aggregation = CompiledAggregation(spec, timeframe, timestamp, group_type)
        return out

    def _timeframe(self, rule: SigmaRule, out: CompiledRule) -> tuple[int | None, SQL | None]:
        """An aggregation rule's timeframe in seconds and its timestamp expression
        (None if the data has no such column)."""
        if rule.timeframe is None:
            return None, None
        return parse_timeframe(rule.timeframe), self.event_time("timeframe", rule.timeframe, out)

    def event_time(self, key: str, value: str, used: ColumnUse) -> SQL | None:
        """The event time as a UTC ``TIMESTAMP`` expression, for a rule with ``key: value``
        (a timeframe or timespan). None if the data has no such column."""
        path = self.mapping.timestamp
        if path is None:
            raise UnsupportedFeature(f"{key}-without-timestamp", f"{key} {value} needs the event time: set 'timestamp' in the mapping or pass --timestamp")
        col = self.column(path, used)
        return None if col is None else _timestamp_expr(*col)

    # -- schema helpers ------------------------------------------------------------------

    def column(self, path: ColumnPath, used: ColumnUse) -> tuple[str, str] | None:
        """Quoted reference and type of a column that a rule uses, None if the data has
        no such column."""
        used.columns.add(path)
        ctype = self.column_type(path)
        if ctype is None:
            used.missing_columns.add(path)
            return None
        return column_ref(path), ctype

    def column_type(self, path: ColumnPath) -> str | None:
        """Type of a column; VARCHAR when compiling without a schema."""
        if self.schema is None:
            return "VARCHAR"
        return self.schema.column_type(path)

    def keyword_columns(self) -> list[ColumnPath]:
        if self._keyword_fields is not None:
            return list(self._keyword_fields)
        if self.schema is not None:
            return self.schema.string_columns()
        raise UnsupportedFeature("keyword-search-without-columns", "configure keyword_fields in the mapping or compile against data")


class _Ctx:
    """Per (rule, log-source) compilation state."""

    def __init__(self, compiler: Compiler, source: SourceMapping, out: CompiledRule) -> None:
        self.c = compiler
        self.src = source
        self.out = out
        self._cache: dict[str, _Expr] = {}

    # condition tree -> expr
    def condition(self, node: CondNode, rule: SigmaRule) -> _Expr:
        if isinstance(node, Ident):
            if node.name not in self._cache:
                self._cache[node.name] = self.search(rule.detections[node.name])
            return self._cache[node.name]
        if isinstance(node, Not):
            return _not(self.condition(node.operand, rule))
        if isinstance(node, And):
            return _and(self.condition(o, rule) for o in node.operands)
        if isinstance(node, Or):
            return _or(self.condition(o, rule) for o in node.operands)
        assert isinstance(node, OfPattern)
        subs = [self.condition(Ident(n), rule) for n in node.names]
        if node.count is None:
            return _and(subs)
        if node.count == 1:
            return _or(subs)
        if node.count > len(subs):
            return _FALSE
        summed = sum_of([SQL("CAST(", _render_flat(s), " AS INTEGER)") for s in subs])
        return _Leaf(SQL("(", summed, f" >= {node.count})"), nullable=False)

    def search(self, node: SearchNode) -> _Expr:
        if isinstance(node, AllOf):
            return _and(self.search(i) for i in node.items)
        if isinstance(node, AnyOf):
            return _or(self.search(i) for i in node.items)
        return self.item(node)

    # -- aggregation -------------------------------------------------------------------

    def aggregate_columns(self, spec: Aggregation) -> AggregateColumns:
        return AggregateColumns(
            group=None if spec.group_by is None else self._aggregate_column(spec.group_by),
            value=None if spec.field is None else self._aggregate_column(spec.field),
        )

    def _aggregate_column(self, sigma_field: str) -> tuple[str, str] | None:
        return self.c.column(self.resolve(sigma_field), self.out)

    # -- detection items ---------------------------------------------------------------

    def resolve(self, sigma_field: str) -> ColumnPath:
        return self.c.mapping.column_for(self.src, sigma_field)

    def item(self, item: DetectionItem) -> _Expr:
        mods = item.modifiers
        for m in mods:
            if m not in _KNOWN_MODIFIERS:
                raise UnsupportedFeature(f"modifier:{m}")
        if any(f in mods for f in ("i", "m", "s")) and "re" not in mods:
            raise RuleParseError(f"regex flag modifier without |re in {'|'.join(mods)}")
        if item.field is None:
            return self._keyword_item(item)
        path = self.resolve(item.field)
        self.out.columns.add(path)
        ctype = self.c.column_type(path)
        if "exists" in mods:
            return self._exists(item, path, ctype)
        if ctype is None:
            self.out.missing_columns.add(path)
            expr: _Expr = _FALSE
        else:
            col = column_ref(path)
            expr = _coalesce(self._values_expr(item, lambda v: self._match(col, ctype, v, item)))
        if "neq" in mods:
            return _not(expr)
        return expr

    def _exists(self, item: DetectionItem, path: ColumnPath, ctype: str | None) -> _Expr:
        if len(item.values) != 1 or not isinstance(item.values[0], bool):
            raise RuleParseError(f"|exists needs a single boolean value, got {item.values!r}")
        want = item.values[0]
        if ctype is None:
            return _TRUE if not want else _FALSE
        return _Leaf(SQL(column_ref(path), " IS NOT NULL" if want else " IS NULL"), nullable=False)

    def _keyword_item(self, item: DetectionItem) -> _Expr:
        if set(item.modifiers) - {"all", "contains", "startswith", "endswith", "cased", "windash", "re", "i", "m", "s"}:
            raise UnsupportedFeature("keyword-modifier", "|".join(item.modifiers))
        cols = self.c.keyword_columns()
        exprs: list[_Expr] = []
        for path in cols:
            ctype = self.c.column_type(path)
            if ctype is None:
                self.out.missing_columns.add(path)
                continue
            if self.c._keyword_fields is not None:  # otherwise it is just any column with text
                self.out.columns.add(path)
            col = column_ref(path)

            def match(v: _V, col: str = col, ctype: str = ctype) -> _Expr:
                # keywords are unbound full-text searches: implicit *...* around the value
                # (a regex is already unanchored)
                if "re" in item.modifiers:
                    return self._match(col, ctype, v, item)
                if isinstance(v, _Str):
                    v = _Str(v.s.contains(), v.cased)
                elif isinstance(v, str):
                    v = _Str(SigmaString.parse(v).contains(), "cased" in item.modifiers)
                elif isinstance(v, (int, float)) and not isinstance(v, bool):
                    v = _Str(SigmaString.literal(str(v)).contains(), False)
                return self._match(col, ctype, v, item)

            exprs.append(self._values_expr(item, match))
        if not exprs:
            return _FALSE
        # NOTE: with |all, each keyword may be found in a different column.
        return _coalesce(_or(exprs))

    def _values_expr(self, item: DetectionItem, match: Callable[[_V], _Expr]) -> _Expr:
        groups = self._apply_modifiers(item)
        group_exprs = [self._merge(_or(match(v) for v in alts)) for alts in groups]
        if "all" in item.modifiers:
            return _and(group_exprs)
        return self._merge(_or(group_exprs))

    def _merge(self, expr: _Expr) -> _Expr:
        if not self.c.merge_regex:
            return expr
        return _merge_string_matches(expr, self.out.regexes)

    # -- modifier pipeline -------------------------------------------------------------

    def _apply_modifiers(self, item: DetectionItem) -> list[list[_V]]:
        """Turn raw YAML values into groups of alternatives, applying modifiers in order."""
        mods = item.modifiers
        cased = "cased" in mods
        groups: list[list[_V]] = []
        for raw in item.values:
            groups.extend(self._expand_placeholders(raw) if "expand" in mods else [[raw]])
        is_typed = any(m in _TYPE_MODIFIERS for m in mods)
        for m in mods:
            if m in ("all", "neq", "cased", "expand", "i", "m", "s") or m in _TYPE_MODIFIERS:
                continue
            if m in ("contains", "startswith", "endswith"):
                if is_typed:  # e.g. fieldref|contains: handled at match time
                    continue
                groups = [[self._string_op(v, m, cased) for v in alts] for alts in groups]
            elif m == "windash":
                groups = [[w for v in alts for w in self._windash(v, cased)] for alts in groups]
            elif m in _ENCODINGS:
                groups = [[_Encoded(encode_text(self._plain_text(v, m), m)) for v in alts] for alts in groups]
            elif m == "base64":
                groups = [[_Str(SigmaString.literal(b64(self._bytes(v, m))), True) for v in alts] for alts in groups]
            elif m == "base64offset":
                groups = [[_Str(SigmaString.literal(o), True) for v in alts for o in b64_offsets(self._bytes(v, m))] for alts in groups]
            else:  # pragma: no cover - guarded by _KNOWN_MODIFIERS
                raise UnsupportedFeature(f"modifier:{m}")
        return groups

    def _expand_placeholders(self, raw: Scalar) -> list[list[_V]]:
        if not isinstance(raw, str):
            return [[raw]]
        names = _PLACEHOLDER_RE.findall(raw)
        if not names:
            return [[raw]]
        missing = [n for n in names if n not in self.c.mapping.placeholders]
        if missing:
            raise UnsupportedFeature("modifier:expand", f"no value for placeholder(s) {', '.join('%' + n + '%' for n in missing)} in mapping")
        alts: list[str] = [raw]
        for n in dict.fromkeys(names):
            alts = [a.replace(f"%{n}%", v) for a in alts for v in self.c.mapping.placeholders[n]]
        return [list(alts)]

    @staticmethod
    def _to_str(v: _V, cased: bool) -> _Str:
        if isinstance(v, _Str):
            return v
        if isinstance(v, str):
            return _Str(SigmaString.parse(v), cased)
        if isinstance(v, bool) or v is None:
            raise RuleParseError(f"string modifier applied to {v!r}")
        if isinstance(v, (int, float)):
            return _Str(SigmaString.literal(str(v)), cased)
        raise UnsupportedFeature("encoding-without-base64")

    def _string_op(self, v: _V, op: str, cased: bool) -> _V:
        s = self._to_str(v, cased)
        return _Str(getattr(s.s, op)(), s.cased)

    def _windash(self, v: _V, cased: bool) -> list[_V]:
        s = self._to_str(v, cased)
        return [_Str(x, s.cased) for x in s.s.windash()]

    @staticmethod
    def _plain_text(v: _V, mod: str) -> str:
        if isinstance(v, str):
            return SigmaString.parse(v).plain()
        if isinstance(v, _Str):
            return v.s.plain()
        if isinstance(v, (int, float)) and not isinstance(v, bool):
            return str(v)
        raise UnsupportedFeature(f"modifier:{mod}", f"cannot encode {v!r}")

    def _bytes(self, v: _V, mod: str) -> bytes:
        if isinstance(v, _Encoded):
            return v.data
        return self._plain_text(v, mod).encode("utf-8")

    # -- single value -> SQL --------------------------------------------------------------

    def _match(self, col: str, ctype: str, v: _V, item: DetectionItem) -> _Expr:
        mods = item.modifiers
        as_text = _as_text(col, ctype)
        if "re" in mods:
            return self._regex(as_text, v, mods)
        if "cidr" in mods:
            return self._cidr(as_text, v)
        for m, op in _CMP_OPS.items():
            if m in mods:
                num = self._number(v, m)
                lhs = col if _is_numeric_type(ctype) else f"TRY_CAST({as_text} AS DOUBLE)"
                return _Leaf(SQL(lhs, f" {op} ", _number_param(num, ctype)))
        for part in _TIME_PARTS:
            if part in mods:
                num = self._number(v, part)
                ts = in_utc(col, ctype).sql if _is_type(ctype, ("TIMESTAMP", "DATE")) else f"TRY_CAST({as_text} AS TIMESTAMP)"
                return _Leaf(SQL(f"date_part('{part}', {ts}) = ", Param(num)))
        if "fieldref" in mods:
            return self._fieldref(as_text, v, mods)
        if isinstance(v, _Encoded):
            raise UnsupportedFeature("encoding-without-base64")
        if v is None:
            return _Leaf(SQL(f"{col} IS NULL"), nullable=False)
        if isinstance(v, bool):
            if ctype.upper() == "BOOLEAN":
                return _Leaf(SQL(f"{col} = ", Param(v)))
            v = _Str(SigmaString.literal("true" if v else "false"), False)
        if isinstance(v, (int, float)):
            if _is_numeric_type(ctype):
                return _Leaf(SQL(f"{col} = ", _number_param(v, ctype)))
            v = _Str(SigmaString.literal(str(v)), "cased" in mods)
        if isinstance(v, str):
            v = _Str(SigmaString.parse(v), "cased" in mods)
        assert isinstance(v, _Str)
        if _is_numeric_type(ctype) and not v.s.has_wildcards:
            text = v.s.plain()
            if _INT_RE.match(text):
                return _Leaf(SQL(f"{col} = ", _number_param(int(text), ctype)))
            if _NUM_RE.match(text):
                return _Leaf(SQL(f"{col} = ", _number_param(float(text), ctype)))
        like = (as_text, v.s, v.cased)
        if v.cased and not v.s.has_wildcards:
            return _Leaf(SQL(f"{as_text} = ", Param(v.s.plain())), like=like)
        op = "LIKE" if v.cased else "ILIKE"
        return _Leaf(SQL(f"{as_text} {op} ", Param(v.s.to_like_pattern()), " ESCAPE '\\'"), like=like)

    @staticmethod
    def _number(v: _V, mod: str) -> int | float:
        if isinstance(v, (int, float)) and not isinstance(v, bool):
            return v
        if isinstance(v, str) and _NUM_RE.match(v.strip()):
            t = v.strip()
            return int(t) if _INT_RE.match(t) else float(t)
        raise RuleParseError(f"|{mod} needs a number, got {v!r}")

    def _regex(self, as_text: str, v: _V, mods: tuple[str, ...]) -> _Expr:
        if not isinstance(v, str):
            raise RuleParseError(f"|re needs a string, got {v!r}")
        flags = "".join(f for f in ("i", "m", "s") if f in mods)
        pattern = f"(?{flags}){v}" if flags else v
        self.out.regexes.append(pattern)
        return _Leaf(SQL(f"regexp_matches({as_text}, ", Param(pattern), ")"))

    @staticmethod
    def _cidr(as_text: str, v: _V) -> _Expr:
        if not isinstance(v, str):
            raise RuleParseError(f"|cidr needs a string, got {v!r}")
        try:
            net = ipaddress.ip_network(v.strip(), strict=False)
        except ValueError as e:
            raise RuleParseError(f"invalid CIDR {v!r}: {e}") from e
        if isinstance(net, ipaddress.IPv6Network):
            return _and(_Leaf(t) for t in _ipv6_cidr_sql(as_text, net))
        return _or(_Leaf(t) for t in _ipv4_cidr_sql(as_text, net))

    def _fieldref(self, as_text: str, v: _V, mods: tuple[str, ...]) -> _Expr:
        if not isinstance(v, str):
            raise RuleParseError(f"|fieldref needs a field name, got {v!r}")
        path = self.resolve(v)
        self.out.columns.add(path)
        otype = self.c.column_type(path)
        if otype is None:
            self.out.missing_columns.add(path)
            return _FALSE
        other = column_ref(path)
        other = _as_text(other, otype)
        a, b = (as_text, other) if "cased" in mods else (f"lower({as_text})", f"lower({other})")
        if "contains" in mods:
            return _Leaf(SQL(f"contains({a}, {b})"))
        if "startswith" in mods:
            return _Leaf(SQL(f"starts_with({a}, {b})"))
        if "endswith" in mods:
            return _Leaf(SQL(f"ends_with({a}, {b})"))
        return _Leaf(SQL(f"{a} = {b}"))


def _ipv4_cidr_sql(as_text: str, net: ipaddress.IPv4Network) -> list[SQL]:
    """IPv4 CIDR as string tests on dotted-quad text (ORed by the caller).

    The prefix is rounded up to a whole octet and the network is split into the
    matching octet-aligned subnets, e.g. 172.16.0.0/12 becomes 16 prefixes
    ``172.16.`` .. ``172.31.``. The trailing dot keeps ``10.1.`` from matching
    ``10.10.x.x``. Networks smaller than /24 are listed address by address.
    Assumes canonical dotted-quad text (no leading zeros, no IPv4-mapped IPv6).
    """
    plen = net.prefixlen
    if plen == 0:
        return [SQL(f"regexp_matches({as_text}, ", Param(r"^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$"), ")")]
    if plen > 24:
        addrs = [str(a) for a in net]  # at most 128 addresses
        if len(addrs) == 1:
            return [SQL(f"{as_text} = ", Param(addrs[0]))]
        return [SQL(f"{as_text} IN (", SQL.join(", ", (SQL(Param(a)) for a in addrs)), ")")]
    octets = -(-plen // 8)  # ceil(plen / 8)
    subnets = list(net.subnets(new_prefix=octets * 8)) if octets * 8 != plen else [net]
    prefixes = [".".join(str(sub.network_address).split(".")[:octets]) + "." for sub in subnets]
    return [SQL(f"starts_with({as_text}, ", Param(p), ")") for p in prefixes]


# ---------------------------------------------------------------------------------
# Merging ORed string matches into one regular expression

MAX_ALTERNATIVES = 64  # per generated regex; keeps RE2 programs small


def _re_escape(text: str) -> str:
    """Escape for RE2: ASCII punctuation gets a backslash, control characters become
    \\x{..}; everything else (letters, digits, space, non-ASCII) is literal."""
    out: list[str] = []
    for ch in text:
        o = ord(ch)
        if o < 32 or o == 127:
            out.append(f"\\x{{{o:02x}}}")
        elif o < 128 and not ch.isalnum() and ch not in " _":
            out.append("\\" + ch)
        else:
            out.append(ch)
    return "".join(out)


def sigma_to_regex(s: SigmaString) -> str:
    """A Sigma string as an RE2 pattern with LIKE semantics: anchored at both ends
    unless the string starts/ends with ``*``; ``*`` -> ``.*``, ``?`` -> ``.``.
    Must be used with the ``s`` flag so wildcards also match newlines."""
    parts = list(s.parts)
    head = "^"
    tail = "$"
    while parts and parts[0] is Wildcard.MULTI:
        parts.pop(0)
        head = ""
    while parts and parts[-1] is Wildcard.MULTI:
        parts.pop()
        tail = ""
    body = "".join(".*" if p is Wildcard.MULTI else "." if p is Wildcard.SINGLE else _re_escape(p) for p in parts)
    return head + body + tail


def _merge_string_matches(expr: _Expr, patterns: list[str]) -> _Expr:
    """Replace >= 2 ORed plain string matches on the same column by regexp_matches."""
    if not isinstance(expr, _Op) or expr.op != "OR":
        return expr
    buckets: dict[tuple[str, bool], list[SigmaString]] = {}
    for c in expr.children:
        if isinstance(c, _Leaf) and c.like is not None:
            buckets.setdefault((c.like[0], c.like[2]), []).append(c.like[1])
    if all(len(v) < 2 for v in buckets.values()):
        return expr
    out: list[_Expr] = []
    done: set[tuple[str, bool]] = set()
    for c in expr.children:
        if not (isinstance(c, _Leaf) and c.like is not None) or len(buckets[(c.like[0], c.like[2])]) < 2:
            out.append(c)
            continue
        key = (c.like[0], c.like[2])
        if key in done:
            continue
        done.add(key)
        col, cased = key
        values = list(dict.fromkeys(buckets[key]))
        flags = "(?s)" if cased else "(?is)"
        for i in range(0, len(values), MAX_ALTERNATIVES):
            alts = "|".join(sigma_to_regex(v) for v in values[i : i + MAX_ALTERNATIVES])
            pattern = f"{flags}(?:{alts})"
            patterns.append(pattern)
            out.append(_Leaf(SQL(f"regexp_matches({col}, ", Param(pattern), ")")))
    return _or(out)


# Text form check for IPv6 without embedded IPv4: 3..8 groups of up to 4 hex digits.
_IPV6_TEXT_RE = r"^[0-9a-f]{0,4}(:[0-9a-f]{0,4}){2,7}$"


def _ipv6_cidr_sql(as_text: str, net: ipaddress.IPv6Network) -> list[SQL]:
    """IPv6 CIDR in plain SQL (ANDed by the caller), no extension required.

    The address text is expanded in SQL -- ``::`` is replaced by the missing number of
    ``0:`` groups -- and each 16-bit group the prefix covers is compared as a
    zero-padded 4-digit hex string: equality for fully covered groups, a ``BETWEEN``
    range for the group the prefix ends in. Lower-case fixed-width hex sorts like the
    numbers it encodes, so the range test is exact. Addresses with an embedded IPv4
    part (``::ffff:1.2.3.4``) or a zone index (``fe80::1%eth0``) do not match.
    """
    t = f"lower({as_text})"
    ngroups = f"len(regexp_extract_all({t}, '[0-9a-f]+'))"
    expanded = f"trim(replace({t}, '::', ':' || repeat('0:', 8 - {ngroups})), ':')"
    tests = [
        SQL(f"regexp_matches({t}, ", Param(_IPV6_TEXT_RE), ")"),
        SQL(f"(contains({t}, '::') OR {ngroups} = 8)"),
    ]
    value = int(net.network_address)
    plen = net.prefixlen
    for k in range(-(-plen // 16)):  # groups touched by the prefix
        group = (value >> (112 - 16 * k)) & 0xFFFF
        covered = min(16, plen - 16 * k)  # prefix bits inside this group
        hi = group | ((1 << (16 - covered)) - 1)
        g = f"lpad(split_part({expanded}, ':', {k + 1}), 4, '0')"
        if group == hi:
            tests.append(SQL(f"{g} = ", Param(f"{group:04x}")))
        else:
            tests.append(SQL(f"{g} BETWEEN ", Param(f"{group:04x}"), " AND ", Param(f"{hi:04x}")))
    return tests


_KNOWN_MODIFIERS = frozenset(
    {
        "all",
        "contains",
        "startswith",
        "endswith",
        "cased",
        "neq",
        "exists",
        "windash",
        "re",
        "i",
        "m",
        "s",
        "base64",
        "base64offset",
        *_ENCODINGS,
        "cidr",
        "gt",
        "gte",
        "lt",
        "lte",
        "fieldref",
        "expand",
        *_TIME_PARTS,
    }
)


def compile_rule(rule: SigmaRule, mapping: FieldMapping = IDENTITY, schema: Schema | None = None) -> CompiledRule:
    return Compiler(mapping, schema).compile(rule)
