"""Sigma correlation rules: model, YAML parser and the references between rules.

Implements version 2.1.0 (2025-08-02) of the Sigma Correlation Rules Specification:
https://github.com/SigmaHQ/sigma-specification/blob/v2.1.0/specification/sigma-correlation-rules-specification.md
The SQL is built in :mod:`sigmaduck.correlation_sql`.
"""

from __future__ import annotations

from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field, replace
from typing import Any

from .errors import RuleParseError, RuleReferenceError
from .rule import SigmaRule, _opt_str, document_location, load_documents, parse_rule, parse_timeframe

CORRELATION_TYPES = ("event_count", "value_count", "temporal", "temporal_ordered")
# In the specification since 2.1.0. They are loaded, so that the rules they refer to are
# known, and rejected when they are compiled.
METRIC_TYPES = ("value_sum", "value_avg", "value_percentile")

OPERATORS = {"gt": ">", "gte": ">=", "lt": "<", "lte": "<=", "eq": "=", "neq": "<>"}


def count_range(correlation_type: str, rules: int) -> tuple[int, int | None]:
    """The lowest and highest count that a time window can have. A window has at least one
    event, which may lack the field of a ``value_count``."""
    if correlation_type == "value_count":
        return 0, None
    return 1, rules if correlation_type.startswith("temporal") else None


@dataclass(frozen=True)
class CountCondition:
    """The comparisons of a correlation ``condition``; all of them must hold."""

    comparisons: tuple[tuple[str, int], ...]  # (operator name, number)

    def holds(self, n: int) -> bool:
        tests = {"gt": n.__gt__, "gte": n.__ge__, "lt": n.__lt__, "lte": n.__le__, "eq": n.__eq__, "neq": n.__ne__}
        return all(tests[op](v) for op, v in self.comparisons)

    def outcomes(self, low: int, high: int | None = None) -> list[bool]:
        """Whether the condition holds, for counts from ``low`` to ``high`` in ascending
        order. The answer only changes next to a number of the condition, so those
        counts and the limits stand for all others."""
        points = {low} | {v + d for _, v in self.comparisons for d in (-1, 0, 1)} | ({high} if high is not None else set())
        return [self.holds(n) for n in sorted(points) if n >= low and (high is None or n <= high)]

    def __str__(self) -> str:
        return " and ".join(f"{OPERATORS[op]} {v}" for op, v in self.comparisons)


@dataclass(frozen=True)
class CorrelationRule:
    title: str
    id: str | None
    level: str | None
    status: str | None
    type: str
    rules: tuple[str, ...]  # ids or names, as written
    group_by: tuple[str, ...]
    timespan: str  # as written, e.g. "5m"
    condition: CountCondition | str | None = None  # str: a boolean expression over rule names (pySigma)
    fields: tuple[str, ...] = ()  # condition.field, value_count only
    aliases: Mapping[str, Mapping[str, str]] = field(default_factory=dict)  # alias -> rule -> field
    generate: bool = False
    tags: tuple[str, ...] = ()
    source: str | None = None
    raw: Mapping[str, Any] = field(default_factory=dict, compare=False, repr=False)
    name: str | None = None
    document: int | None = None

    @property
    def display_id(self) -> str:
        return self.id or self.title

    @property
    def location(self) -> str:
        return document_location(self.source, self.document)

    @property
    def timespan_seconds(self) -> int:
        return parse_timeframe(self.timespan, "timespan")

    @property
    def text(self) -> str:
        """The correlation in one line, e.g. ``value_count(User) >= 10 by Host within 5m``."""
        args = self.fields if self.type not in ("temporal", "temporal_ordered") else self.rules
        out = self.type + (f"({', '.join(args)})" if args else "")
        if self.condition is not None:
            out += f" {self.condition}"
        return out + (f" by {', '.join(self.group_by)}" if self.group_by else "") + f" within {self.timespan}"


Rule = SigmaRule | CorrelationRule


# ---------------------------------------------------------------------------------
# YAML


def _is_name(value: Any) -> bool:
    return value is not None and not isinstance(value, (dict, list)) and str(value) != "" and "\x00" not in str(value)


def _names(value: Any, where: str) -> tuple[str, ...]:
    """A list of names; a single name may be written without the list."""
    items = value if isinstance(value, list) else [] if value is None else [value]
    if not all(_is_name(i) for i in items):
        raise RuleParseError(f"{where} must be a list of names")
    return tuple(str(i) for i in items)


def _parse_aliases(value: Any, where: str) -> dict[str, dict[str, str]]:
    if value is None:
        return {}
    if not isinstance(value, dict) or not all(isinstance(v, dict) and v for v in value.values()):
        raise RuleParseError(f"{where}: aliases must map each alias to {{rule name: field}}")
    for alias, by_rule in value.items():
        if not all(_is_name(f) for f in by_rule.values()):
            raise RuleParseError(f"{where}: alias {alias!r} must give one field name per rule")
    return {str(alias): {str(rule): str(f) for rule, f in by_rule.items()} for alias, by_rule in value.items()}


def _parse_condition(value: Any, ctype: str, rule_count: int, where: str) -> tuple[CountCondition | str | None, tuple[str, ...]]:
    """``(condition, fields)`` from the ``condition`` of a correlation."""
    temporal = ctype in ("temporal", "temporal_ordered")
    if isinstance(value, str) and temporal:
        return value, ()
    if value is None and temporal:
        return None, ()
    if not isinstance(value, dict):
        raise RuleParseError(f"{where}: {ctype} needs a condition such as 'gte: 10'")
    fields = _names(value.get("field"), f"{where}: condition.field")
    if ctype == "value_count" and not fields:
        raise RuleParseError(f"{where}: value_count needs condition.field, the field whose values are counted")
    if ctype != "value_count" and fields:
        raise RuleParseError(f"{where}: condition.field is only used by value_count, not by {ctype}")
    comparisons: list[tuple[str, int]] = []
    for op, number in value.items():
        if op == "field":
            continue
        if op not in OPERATORS:
            raise RuleParseError(f"{where}: unknown condition operator {op!r}; expected one of {', '.join(OPERATORS)}")
        if isinstance(number, bool) or not isinstance(number, int):
            raise RuleParseError(f"{where}: condition '{op}' needs a whole number, got {number!r}")
        if abs(number) >= 2**63:
            raise RuleParseError(f"{where}: the number of condition '{op}' is too large")
        comparisons.append((op, number))
    if not comparisons:
        raise RuleParseError(f"{where}: the condition has no comparison; expected one of {', '.join(OPERATORS)}")
    condition = CountCondition(tuple(comparisons))
    low, high = count_range(ctype, rule_count)
    if not any(condition.outcomes(low, high)):  # it would run and never match, which looks like "nothing found"
        limits = f"between 1 and {high}, the number of rules" if temporal else f"{low} or more"
        raise RuleParseError(f"{where}: the condition '{condition}' can never hold: the count is always {limits}")
    return condition, fields


def parse_correlation(doc: Mapping[str, Any], source: str | None = None) -> CorrelationRule:
    """Build a :class:`CorrelationRule` from an already-loaded YAML document."""
    where = source or "<rule>"
    title = doc.get("title")
    if not isinstance(title, str) or not title:
        raise RuleParseError(f"{where}: missing title")
    c = doc.get("correlation")
    if not isinstance(c, dict):
        raise RuleParseError(f"{where}: 'correlation' must be a mapping")
    ctype = c.get("type")
    if ctype not in CORRELATION_TYPES + METRIC_TYPES:
        raise RuleParseError(f"{where}: unknown correlation type {ctype!r}; expected one of {', '.join(CORRELATION_TYPES)}")
    rules = _names(c.get("rules"), f"{where}: correlation.rules")
    if not rules:
        raise RuleParseError(f"{where}: the correlation refers to no rules")
    for r in rules:
        if rules.count(r) > 1:
            raise RuleParseError(f"{where}: rule {r!r} is listed twice")
    timespan = c.get("timespan")
    if timespan is None:
        raise RuleParseError(f"{where}: missing timespan")
    try:
        parse_timeframe(str(timespan), "timespan")
    except RuleParseError as e:
        raise RuleParseError(f"{where}: {e}") from e
    condition, fields = (None, ()) if ctype in METRIC_TYPES else _parse_condition(c.get("condition"), ctype, len(rules), where)
    # The specification has 'generate' at the top level, pySigma reads it in 'correlation'.
    generate = [d["generate"] for d in (doc, c) if d.get("generate") is not None]
    if any(not isinstance(g, bool) for g in generate) or (True in generate and False in generate):
        raise RuleParseError(f"{where}: 'generate' must be either true or false")
    tags = doc.get("tags") or []
    return CorrelationRule(
        title=title,
        id=_opt_str(doc, "id"),
        level=_opt_str(doc, "level"),
        status=_opt_str(doc, "status"),
        type=ctype,
        rules=rules,
        group_by=tuple(dict.fromkeys(_names(c.get("group-by"), f"{where}: group-by"))),
        timespan=str(timespan).strip(),
        condition=condition,
        fields=tuple(dict.fromkeys(fields)),
        aliases=_parse_aliases(c.get("aliases"), where),
        generate=True in generate,
        tags=tuple(str(t) for t in tags) if isinstance(tags, list) else (),
        source=source,
        raw=doc,
        name=_opt_str(doc, "name"),
    )


def parse_document(doc: Any, source: str | None = None, document: int | None = None) -> Rule:
    """The rule in one YAML document, a detection rule or a correlation rule.
    ``document`` is its position in a file with several documents."""
    where = document_location(source, document) if document is not None else source
    rule = parse_correlation(doc, where) if isinstance(doc, dict) and "correlation" in doc else parse_rule(doc, where)
    return rule if document is None else replace(rule, source=source, document=document)


def load_rules_text(text: str, source: str | None = None) -> list[Rule]:
    """Every rule in a YAML text with one or more documents (``---``), for example a
    correlation and the rules it refers to."""
    docs = load_documents(text, source)
    return [parse_document(d, source, i if len(docs) > 1 else None) for i, d in enumerate(docs, 1)]


# ---------------------------------------------------------------------------------
# References


@dataclass(frozen=True)
class ResolvedCorrelation:
    """A correlation with the rules it refers to. ``children`` has the order of
    ``rule.rules``; ``aliases`` maps an alias to the field name for each child, by index."""

    rule: CorrelationRule
    children: tuple[SigmaRule | ResolvedCorrelation, ...]
    aliases: Mapping[str, Mapping[int, str]] = field(default_factory=dict)

    def field_name(self, name: str, child: int) -> str:
        """The field that ``name`` stands for in the events of one of the rules."""
        return self.aliases.get(name, {}).get(child, name)

    def base_rules(self) -> list[SigmaRule]:
        """The detection rules below this correlation, each once, in order."""
        out: list[SigmaRule] = []
        for c in self.children:
            for r in [c] if isinstance(c, SigmaRule) else c.base_rules():
                if not any(r is o for o in out):
                    out.append(r)
        return out


def _label(rule: Rule) -> str:
    return rule.name or rule.id or rule.title


def _same_content(a: Rule, b: Rule) -> bool:
    return type(a) is type(b) and a.raw == b.raw and replace(a, source=None, document=None) == replace(b, source=None, document=None)


class RuleSet:
    """The rules that correlations can refer to, by id or name.

    The specification calls a name unique per correlation, so files with several
    documents may use the same names for different rules: a reference is looked up in
    the correlation's own file first, then in all rules.

    ``not_loaded`` maps ids and names of rules that could not be loaded to the reason,
    which is then part of the message.
    """

    def __init__(self, rules: Iterable[Rule], not_loaded: Mapping[str, str] | None = None) -> None:
        self._rules: dict[str, list[Rule]] = {}
        self._not_loaded = not_loaded or {}
        for r in rules:
            for ref in {r.id, r.name} - {None}:
                self._rules.setdefault(str(ref), []).append(r)

    def find(self, ref: str, referrer: CorrelationRule) -> Rule:
        """The rule that ``referrer`` means by ``ref``."""
        where = referrer.location
        found = self._rules.get(ref, [])
        if not found:
            reason = f"could not be loaded: {self._not_loaded[ref]}" if ref in self._not_loaded else "is not among the loaded rules"
            raise RuleReferenceError(f"{where}: the rule {ref!r} it refers to {reason}")
        same_file = [r for r in found if r.source is not None and r.source == referrer.source]
        different: list[Rule] = []
        for r in same_file or found:
            if not any(_same_content(r, d) for d in different):  # a file given twice is no conflict
                different.append(r)
        if len(different) > 1:
            raise RuleReferenceError(
                f"{where}: {ref!r} is ambiguous, it is the id or name of {len(different)} rules: {', '.join(r.location for r in different)}"
            )
        return different[0]

    def resolve(self, rule: CorrelationRule) -> ResolvedCorrelation:
        """``rule`` with all its references, including those of nested correlations."""
        return self._resolve(rule, ())

    def _resolve(self, rule: CorrelationRule, path: tuple[CorrelationRule, ...]) -> ResolvedCorrelation:
        path = (*path, rule)
        children: list[Rule] = []
        for ref in rule.rules:
            child = self.find(ref, rule)
            if any(child is c for c in children):
                raise RuleReferenceError(f"{rule.location}: rule {_label(child)!r} is listed twice, by id and by name")
            if any(child is p for p in path):
                raise RuleReferenceError(f"{rule.location}: circular reference: {' -> '.join(_label(r) for r in (*path, child))}")
            children.append(child)
        aliases: dict[str, dict[int, str]] = {}
        for alias, by_rule in rule.aliases.items():
            for ref, field_name in by_rule.items():
                index = [i for i, c in enumerate(children) if ref in (rule.rules[i], c.id, c.name)]
                if not index:
                    raise RuleReferenceError(f"{rule.location}: alias {alias!r} is defined for {ref!r}, which is not one of the rules of the correlation")
                if aliases.setdefault(alias, {}).setdefault(index[0], field_name) != field_name:
                    raise RuleReferenceError(f"{rule.location}: alias {alias!r} is defined twice for the same rule")
        return ResolvedCorrelation(rule, tuple(self._resolve(c, path) if isinstance(c, CorrelationRule) else c for c in children), aliases)

    def building_blocks(self, rules: Iterable[Rule]) -> list[Rule]:
        """The rules that are not to be reported on their own when ``rules`` are run: all
        that the correlations among them refer to, also through other correlations. A
        correlation with ``generate: true`` asks for the rules it refers to."""
        used = [r for r in rules if isinstance(r, CorrelationRule)]
        seen = {id(r) for r in used}
        hidden: dict[int, Rule] = {}
        generated: set[int] = set()
        for r in used:
            for ref in r.rules:
                try:
                    child = self.find(ref, r)
                except RuleReferenceError:
                    continue  # reported when the correlation is resolved
                if r.generate:
                    generated.add(id(child))
                else:
                    hidden[id(child)] = child
                if isinstance(child, CorrelationRule) and id(child) not in seen:
                    seen.add(id(child))
                    used.append(child)
        return [r for i, r in hidden.items() if i not in generated]
