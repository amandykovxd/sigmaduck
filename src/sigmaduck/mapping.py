"""Field-mapping / log-source configuration.

A mapping file tells the compiler, for each Sigma log source, (a) which extra
conditions select those events from a mixed table (e.g. ``EventID = 1`` and the
Sysmon channel for ``process_creation``), and (b) which column each Sigma field
name lives in. Example::

    name: windows
    unmapped_fields: passthrough      # or: error
    unmatched_logsource: skip         # or: passthrough
    keyword_fields: [Message]         # columns searched by keyword (list) detections
    timestamp: TimeCreated            # event time column, for aggregation timeframes and correlations
    fields:                           # global renames, apply to every log source
      EventID: EventID
    placeholders:                     # values for the |expand modifier
      Administrators: ['Administrator', 'adm_*']
    logsources:
      - name: sysmon_process_creation
        product: windows
        category: process_creation
        conditions:                   # a Sigma detection map, ANDed to every rule
          EventID: 1
          Channel: Microsoft-Windows-Sysmon/Operational
        fields:
          Image: Image
      - name: security_4688
        product: windows
        category: process_creation
        conditions: {EventID: 4688, Channel: Security}
        fields:
          Image: NewProcessName       # a list such as [process, executable] addresses a STRUCT field

When several ``logsources`` entries match a rule, the rule is compiled once per
entry and the results are ORed. Entries marked ``fallback: true`` are only used
when no regular entry matches (e.g. a catch-all for ``product: windows``).
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from importlib import resources
from pathlib import Path
from typing import Any

import yaml

from .errors import MappingError, RuleParseError
from .rule import AllOf, LogSource, YamlLoader, _parse_map

ColumnPath = tuple[str, ...]


def _column(value: Any, where: str) -> ColumnPath:
    if isinstance(value, str) and value:
        return (value,)
    if isinstance(value, list) and value and all(isinstance(v, str) and v for v in value):
        return tuple(value)
    raise MappingError(f"{where}: column must be a non-empty string or list of strings, got {value!r}")


def _fields(raw: Any, where: str) -> dict[str, ColumnPath]:
    if raw is None:
        return {}
    if not isinstance(raw, dict):
        raise MappingError(f"{where}: 'fields' must be a mapping")
    return {str(k): _column(v, f"{where}.{k}") for k, v in raw.items()}


@dataclass(frozen=True)
class SourceMapping:
    name: str
    product: str | None = None
    category: str | None = None
    service: str | None = None
    conditions: AllOf | None = None
    fields: Mapping[str, ColumnPath] = field(default_factory=dict)
    fallback: bool = False

    def matches(self, ls: LogSource) -> bool:
        for want, have in ((self.product, ls.product), (self.category, ls.category), (self.service, ls.service)):
            if want is not None and (have is None or want.lower() != have.lower()):
                return False
        return True


@dataclass(frozen=True)
class FieldMapping:
    name: str = "identity"
    description: str = ""
    fields: Mapping[str, ColumnPath] = field(default_factory=dict)
    sources: tuple[SourceMapping, ...] = ()
    unmapped_fields: str = "passthrough"
    unmatched_logsource: str = "passthrough"
    keyword_fields: tuple[ColumnPath, ...] | None = None
    placeholders: Mapping[str, tuple[str, ...]] = field(default_factory=dict)
    timestamp: ColumnPath | None = None  # column with the event time (for aggregation timeframes)

    def sources_for(self, ls: LogSource) -> list[SourceMapping]:
        """Log-source entries that apply to a rule; ``[]`` means the rule is skipped."""
        hits = [s for s in self.sources if not s.fallback and s.matches(ls)]
        if hits:
            return hits
        hits = [s for s in self.sources if s.fallback and s.matches(ls)]
        if hits:
            return hits
        if self.unmatched_logsource == "passthrough":
            return [SourceMapping(name="(unmapped)")]
        return []

    def column_for(self, source: SourceMapping, sigma_field: str) -> ColumnPath:
        if sigma_field in source.fields:
            return source.fields[sigma_field]
        if sigma_field in self.fields:
            return self.fields[sigma_field]
        if self.unmapped_fields == "error":
            raise MappingError(f"field {sigma_field!r} is not mapped for log source {source.name!r}")
        return (sigma_field,)


IDENTITY = FieldMapping()


def parse_mapping(doc: Any, where: str = "<mapping>") -> FieldMapping:
    if not isinstance(doc, dict):
        raise MappingError(f"{where}: mapping file must be a YAML mapping")
    known = {"name", "description", "fields", "logsources", "unmapped_fields", "unmatched_logsource", "keyword_fields", "placeholders", "timestamp"}
    unknown = set(doc) - known
    if unknown:
        raise MappingError(f"{where}: unknown keys {sorted(unknown)}")
    unmapped = doc.get("unmapped_fields", "passthrough")
    if unmapped not in ("passthrough", "error"):
        raise MappingError(f"{where}: unmapped_fields must be 'passthrough' or 'error'")
    sources_raw = doc.get("logsources")
    if sources_raw is None:
        sources_raw = []
    if not isinstance(sources_raw, list):
        raise MappingError(f"{where}: 'logsources' must be a list")
    unmatched = doc.get("unmatched_logsource", "skip" if sources_raw else "passthrough")
    if unmatched not in ("skip", "passthrough"):
        raise MappingError(f"{where}: unmatched_logsource must be 'skip' or 'passthrough'")
    sources: list[SourceMapping] = []
    for i, s in enumerate(sources_raw):
        w = f"{where}: logsources[{i}]"
        if not isinstance(s, dict):
            raise MappingError(f"{w}: must be a mapping")
        bad = set(s) - {"name", "product", "category", "service", "conditions", "fields", "fallback"}
        if bad:
            raise MappingError(f"{w}: unknown keys {sorted(bad)}")
        cond = s.get("conditions")
        conditions: AllOf | None = None
        if cond is not None:
            if not isinstance(cond, dict):
                raise MappingError(f"{w}: 'conditions' must be a Sigma detection map")
            try:
                conditions = _parse_map(cond, w)
            except RuleParseError as e:
                raise MappingError(str(e)) from e
        sources.append(
            SourceMapping(
                name=str(s.get("name") or f"logsource{i}"),
                product=None if s.get("product") is None else str(s["product"]),
                category=None if s.get("category") is None else str(s["category"]),
                service=None if s.get("service") is None else str(s["service"]),
                conditions=conditions,
                fields=_fields(s.get("fields"), w),
                fallback=bool(s.get("fallback", False)),
            )
        )
    kw = doc.get("keyword_fields")
    keyword_fields: tuple[ColumnPath, ...] | None = None
    if kw is not None:
        if not isinstance(kw, list):
            raise MappingError(f"{where}: keyword_fields must be a list")
        keyword_fields = tuple(_column(k, f"{where}: keyword_fields") for k in kw)
    ph_raw = doc.get("placeholders") or {}
    if not isinstance(ph_raw, dict):
        raise MappingError(f"{where}: placeholders must be a mapping")
    placeholders: dict[str, tuple[str, ...]] = {}
    for k, v in ph_raw.items():
        vals = v if isinstance(v, list) else [v]
        placeholders[str(k)] = tuple(str(x) for x in vals)
    ts = doc.get("timestamp")
    return FieldMapping(
        name=str(doc.get("name") or where),
        description=str(doc.get("description") or ""),
        fields=_fields(doc.get("fields"), where),
        sources=tuple(sources),
        unmapped_fields=unmapped,
        unmatched_logsource=unmatched,
        keyword_fields=keyword_fields,
        placeholders=placeholders,
        timestamp=None if ts is None else _column(ts, f"{where}: timestamp"),
    )


def builtin_mappings() -> list[str]:
    root = resources.files("sigmaduck") / "mappings"
    return sorted(p.name[:-4] for p in root.iterdir() if p.name.endswith(".yml"))


def load_mapping(name_or_path: str | Path) -> FieldMapping:
    """Load a mapping from a YAML file path, or by built-in name (e.g. ``windows``)."""
    p = Path(name_or_path)
    if p.suffix in (".yml", ".yaml") or p.exists():
        text = p.read_bytes()
        where = str(p)
    else:
        res = resources.files("sigmaduck") / "mappings" / f"{name_or_path}.yml"
        if not res.is_file():
            raise MappingError(f"no mapping file {str(name_or_path)!r} and no built-in mapping of that name (built-ins: {', '.join(builtin_mappings())})")
        text = res.read_bytes()
        where = f"builtin:{name_or_path}"
    try:
        doc = yaml.load(text, Loader=YamlLoader)  # noqa: S506 - it is a SafeLoader
    except (yaml.YAMLError, ValueError) as e:  # as in load_documents
        raise MappingError(f"{where}: invalid YAML: {e}") from e
    return parse_mapping(doc, where)


def as_paths(cols: Sequence[str]) -> tuple[ColumnPath, ...]:
    return tuple((c,) for c in cols)
