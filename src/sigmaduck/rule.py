"""Sigma rule model and YAML loader."""

from __future__ import annotations

import re
from collections.abc import Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml

from .errors import RuleParseError, UnsupportedFeature

Scalar = str | int | float | bool | None


@dataclass(frozen=True)
class DetectionItem:
    """One ``field|mod1|mod2: values`` entry, or a keyword list when ``field`` is None.

    Values are kept exactly as YAML produced them; how they are interpreted (Sigma
    wildcards, regex, CIDR, number...) depends on the modifiers and is decided by the
    compiler.
    """

    field: str | None
    modifiers: tuple[str, ...]
    values: tuple[Scalar, ...]


@dataclass(frozen=True)
class AllOf:
    """A YAML map: every item must match."""

    items: tuple[SearchNode, ...]


@dataclass(frozen=True)
class AnyOf:
    """A YAML list: at least one element must match."""

    items: tuple[SearchNode, ...]


SearchNode = DetectionItem | AllOf | AnyOf


@dataclass(frozen=True)
class LogSource:
    product: str | None = None
    category: str | None = None
    service: str | None = None

    def __str__(self) -> str:
        parts = [f"{k}={v}" for k, v in (("product", self.product), ("category", self.category), ("service", self.service)) if v]
        return ",".join(parts) or "(none)"


@dataclass(frozen=True)
class SigmaRule:
    title: str
    id: str | None
    level: str | None
    status: str | None
    logsource: LogSource
    detections: Mapping[str, SearchNode]
    conditions: tuple[str, ...]
    tags: tuple[str, ...] = ()
    source: str | None = None
    raw: Mapping[str, Any] = field(default_factory=dict, compare=False, repr=False)
    timeframe: str | None = None  # detection.timeframe as written, e.g. "5m"
    name: str | None = None  # what correlation rules can refer to, besides the id
    document: int | None = None  # position in a file with several YAML documents, from 1

    @property
    def display_id(self) -> str:
        return self.id or self.title

    @property
    def location(self) -> str:
        return document_location(self.source, self.document)


def document_location(source: str | None, document: int | None) -> str:
    """Where a rule comes from, for messages: the file, and the document in it."""
    return (source or "<rule>") + ("" if document is None else f" (document {document})")


_NON_SEARCH_KEYS = frozenset({"condition", "timeframe"})
_DOCUMENT_ACTIONS = ("global", "reset", "repeat")
_TIMEFRAME_RE = re.compile(r"^(\d{1,99})([smhd])$")
_TIMEFRAME_UNITS = {"s": 1, "m": 60, "h": 3600, "d": 86400}
MAX_TIMEFRAME = 365_250 * 86_400  # seconds


def parse_timeframe(text: str, key: str = "timeframe") -> int:
    """A ``timeframe`` (or a correlation's ``timespan``) in seconds. The spec's format is
    a number followed by a lowercase unit: ``s``, ``m``, ``h`` or ``d`` (``30s``, ``5m``,
    ``24h``, ``7d``)."""
    m = _TIMEFRAME_RE.match(text.strip())
    if m is None or int(m.group(1)) == 0:
        raise RuleParseError(f"invalid {key} {text!r}: expected a positive number followed by s, m, h or d, e.g. 5m")
    seconds = int(m.group(1)) * _TIMEFRAME_UNITS[m.group(2)]
    if seconds > MAX_TIMEFRAME:  # DuckDB could not add it to a time
        raise RuleParseError(f"invalid {key} {text!r}: longer than 1000 years")
    return seconds


def _parse_item(key: str, value: Any, where: str) -> DetectionItem:
    if not isinstance(key, str):
        # e.g. an unquoted integer key in YAML
        key = str(key)
    name, *mods = key.split("|")
    modifiers = tuple(m.strip() for m in mods)
    if any(not m for m in modifiers):
        raise RuleParseError(f"{where}: empty modifier in {key!r}")
    values = tuple(value) if isinstance(value, list) else (value,)
    for v in values:
        if isinstance(v, (dict, list)):
            raise RuleParseError(f"{where}: nested {type(v).__name__} as value of {key!r}")
        if not isinstance(v, (str, int, float, bool)) and v is not None:
            # dates and other YAML types: Sigma treats values as strings
            raise RuleParseError(f"{where}: unsupported value type {type(v).__name__} for {key!r}")
    return DetectionItem(field=name or None, modifiers=modifiers, values=values)


def _parse_map(m: Mapping[Any, Any], where: str) -> AllOf:
    if not m:
        raise RuleParseError(f"{where}: empty map")
    return AllOf(tuple(_parse_item(k, v, where) for k, v in m.items()))


def _parse_search(value: Any, where: str) -> SearchNode:
    if isinstance(value, dict):
        return _parse_map(value, where)
    if isinstance(value, list):
        if not value:
            raise RuleParseError(f"{where}: empty list")
        keywords: list[Scalar] = []
        maps: list[SearchNode] = []
        for el in value:
            if isinstance(el, dict):
                maps.append(_parse_map(el, where))
            elif isinstance(el, list):
                raise RuleParseError(f"{where}: nested list")
            else:
                keywords.append(el)
        if keywords:
            maps.insert(0, DetectionItem(None, (), tuple(keywords)))
        return maps[0] if len(maps) == 1 else AnyOf(tuple(maps))
    if isinstance(value, (str, int, float)) and not isinstance(value, bool):
        return DetectionItem(None, (), (value,))
    raise RuleParseError(f"{where}: unsupported search identifier of type {type(value).__name__}")


def _opt_str(doc: Mapping[str, Any], key: str) -> str | None:
    v = doc.get(key)
    if v is None:
        return None
    return str(v)


def parse_rule(doc: Any, source: str | None = None) -> SigmaRule:
    """Build a :class:`SigmaRule` from an already-loaded YAML document."""
    where = source or "<rule>"
    if not isinstance(doc, dict):
        raise RuleParseError(f"{where}: rule is not a YAML mapping")
    if "correlation" in doc:
        raise UnsupportedFeature("correlation-rule", "a correlation is loaded together with the rules it refers to, see load_rules")
    if "filter" in doc and "detection" not in doc:
        raise UnsupportedFeature("sigma-filter")
    if doc.get("action") in _DOCUMENT_ACTIONS:
        raise UnsupportedFeature("multi-document-rule", "documents combined with 'action'")
    title = doc.get("title")
    if not isinstance(title, str) or not title:
        raise RuleParseError(f"{where}: missing title")
    detection = doc.get("detection")
    if not isinstance(detection, dict):
        raise RuleParseError(f"{where}: missing or invalid detection")
    cond = detection.get("condition")
    if isinstance(cond, str):
        conditions: tuple[str, ...] = (cond,)
    elif isinstance(cond, list) and cond and all(isinstance(c, str) for c in cond):
        conditions = tuple(cond)
    else:
        raise RuleParseError(f"{where}: missing or invalid condition")
    # Only used by aggregations (spec); checked when the rule is compiled.
    timeframe = _opt_str(detection, "timeframe")
    detections: dict[str, SearchNode] = {}
    for name, value in detection.items():
        if name in _NON_SEARCH_KEYS:
            continue
        detections[str(name)] = _parse_search(value, f"{where}: detection.{name}")
    ls = doc.get("logsource") or {}
    if not isinstance(ls, dict):
        raise RuleParseError(f"{where}: logsource must be a mapping")
    tags = doc.get("tags") or []
    return SigmaRule(
        title=title,
        id=_opt_str(doc, "id"),
        level=_opt_str(doc, "level"),
        status=_opt_str(doc, "status"),
        logsource=LogSource(_opt_str(ls, "product"), _opt_str(ls, "category"), _opt_str(ls, "service")),
        detections=detections,
        conditions=conditions,
        tags=tuple(str(t) for t in tags) if isinstance(tags, list) else (),
        source=source,
        raw=doc,
        timeframe=timeframe,
        name=_opt_str(doc, "name"),
    )


class YamlLoader(yaml.SafeLoader):
    """PyYAML's safe loader, except for characters that are escaped in two parts, as in
    JSON: it reads ``"\\ud83d\\ude00"`` as an emoji, not as two halves that are no text."""

    def construct_scalar(self, node: Any) -> Any:
        text: str = super().construct_scalar(node)
        if node.tag == "tag:yaml.org,2002:int" and len(text) > 1000:  # 0xfff...: Python can read it, but not print it
            raise ValueError("a number with more than 1000 digits")
        return text.encode("utf-16-le", "surrogatepass").decode("utf-16-le", "surrogatepass")


def load_documents(text: str | bytes, source: str | None = None) -> list[Any]:
    """The YAML documents of a rule file. Several documents are independent rules (a
    correlation and the rules it refers to, usually); the older format where they are
    combined with ``action: global`` is not supported."""
    try:
        docs = [d for d in yaml.load_all(text, Loader=YamlLoader) if d is not None]
    except (yaml.YAMLError, ValueError) as e:  # ValueError: an impossible date
        raise RuleParseError(f"{source or '<rule>'}: invalid YAML: {e}") from e
    except Exception as e:  # PyYAML is not prepared for "!!bool x", or for a thousand nested lists
        raise RuleParseError(f"{source or '<rule>'}: invalid YAML: {e!r}") from e
    if not docs:
        raise RuleParseError(f"{source or '<rule>'}: empty file")
    if any(isinstance(d, dict) and d.get("action") in _DOCUMENT_ACTIONS for d in docs):
        raise UnsupportedFeature("multi-document-rule", "documents combined with 'action'")
    return docs


def load_rule_text(text: str | bytes, source: str | None = None) -> SigmaRule:
    """The one detection rule in a YAML text."""
    docs = load_documents(text, source)
    if len(docs) > 1:
        raise UnsupportedFeature("multi-document-rule", "a file with several rules, see load_rules")
    return parse_rule(docs[0], source)


def load_rule(path: str | Path) -> SigmaRule:
    p = Path(path)
    return load_rule_text(p.read_bytes(), str(p))
