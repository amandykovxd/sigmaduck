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
"""

from __future__ import annotations

import ipaddress
import re
from collections.abc import Callable, Iterable, Sequence
from dataclasses import dataclass, field
from typing import Protocol

from .condition import And, CondNode, Ident, Not, OfPattern, Or, parse_condition
from .errors import RuleParseError, SigmaDuckError, UnsupportedFeature
from .mapping import IDENTITY, ColumnPath, FieldMapping, SourceMapping
from .rule import AllOf, AnyOf, DetectionItem, Scalar, SearchNode, SigmaRule
from .sql import FALSE, SQL, TRUE, Param, ParamValue, column_ref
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
    """
    t = ctype.upper()
    if t == "VARCHAR":
        return col
    if t == "JSON":
        return f"json_extract_string({col}, '$')"
    return f"CAST({col} AS VARCHAR)"


def _is_numeric_type(t: str | None) -> bool:
    return t is not None and t.upper().startswith(_NUMERIC_PREFIXES)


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
class SourcePart:
    """One log-source branch of a compiled rule: the rule matches an event when, for
    some part, both ``condition`` (the mapping's log-source condition) and ``body``
    (the rule's own detection logic, with that source's field names) are true."""

    source: str
    condition: _Expr
    body: _Expr

    def condition_sql(self) -> SQL:
        return _render_flat(_coalesce(self.condition))

    def body_sql(self) -> SQL:
        return _render_flat(self.body)


@dataclass
class CompiledRule:
    rule: SigmaRule
    expr: _Expr
    parts: list[SourcePart] = field(default_factory=list)
    columns: set[ColumnPath] = field(default_factory=set)
    missing_columns: set[ColumnPath] = field(default_factory=set)
    sources: list[str] = field(default_factory=list)
    regexes: list[str] = field(default_factory=list)  # patterns as passed to regexp_matches

    @property
    def where(self) -> SQL:
        return render(self.expr)

    def where_flat(self) -> SQL:
        return _render_flat(self.expr)

    @property
    def always_false(self) -> bool:
        return self.expr == _FALSE

    def query(self, table: str = "events") -> SQL:
        from .sql import quote_ident

        return SQL(f"SELECT *\nFROM {quote_ident(table)}\nWHERE ", self.where)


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
        idents = list(rule.detections)
        conds = [parse_condition(c, idents) for c in rule.conditions]
        sources = self.mapping.sources_for(rule.logsource)
        if not sources:
            raise LogSourceNotMapped(f"no mapping for log source {rule.logsource} in mapping {self.mapping.name!r}")
        out = CompiledRule(rule=rule, expr=_FALSE)
        per_source: list[_Expr] = []
        for src in sources:
            ctx = _Ctx(self, src, out)
            body = _or(ctx.condition(c, rule) for c in conds)
            cond = _TRUE if src.conditions is None else ctx.search(src.conditions)
            if _and([cond, body]) != _FALSE:
                out.parts.append(SourcePart(src.name, cond, body))
            per_source.append(_and([cond, body]))
            out.sources.append(src.name)
        out.expr = _or(per_source)
        return out

    # -- schema helpers ------------------------------------------------------------------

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
        summed = SQL.join(" + ", (SQL("CAST(", _render_flat(s), " AS INTEGER)") for s in subs))
        return _Leaf(SQL("(", summed, f" >= {node.count})"), nullable=False)

    def search(self, node: SearchNode) -> _Expr:
        if isinstance(node, AllOf):
            return _and(self.search(i) for i in node.items)
        if isinstance(node, AnyOf):
            return _or(self.search(i) for i in node.items)
        return self.item(node)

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
                return _Leaf(SQL(lhs, f" {op} ", Param(num)))
        for part in _TIME_PARTS:
            if part in mods:
                num = self._number(v, part)
                ts = col if ctype.upper().startswith(("TIMESTAMP", "DATE")) else f"TRY_CAST({as_text} AS TIMESTAMP)"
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
                return _Leaf(SQL(f"{col} = ", Param(v)))
            v = _Str(SigmaString.literal(str(v)), "cased" in mods)
        if isinstance(v, str):
            v = _Str(SigmaString.parse(v), "cased" in mods)
        assert isinstance(v, _Str)
        if _is_numeric_type(ctype) and not v.s.has_wildcards:
            text = v.s.plain()
            if _INT_RE.match(text):
                return _Leaf(SQL(f"{col} = ", Param(int(text))))
            if _NUM_RE.match(text):
                return _Leaf(SQL(f"{col} = ", Param(float(text))))
        like = (as_text, v.s, v.cased)
        if v.cased and not v.s.has_wildcards:
            return _Leaf(SQL(f"{as_text} = ", Param(v.s.plain())), like=like)
        op = "LIKE" if v.cased else "ILIKE"
        return _Leaf(SQL(f"{as_text} {op} ", Param(v.s.to_like_pattern()), " ESCAPE '\\'"), like=like)

    @staticmethod
    def _number(v: _V, mod: str) -> ParamValue:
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
