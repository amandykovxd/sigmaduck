"""Run compiled rules over JSONL / JSON / Parquet files with DuckDB."""

from __future__ import annotations

import gzip
import tempfile
import time
from collections.abc import Callable, Iterable, Iterator, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import duckdb

from .compiler import HIT_COLUMN, CompiledRule, Compiler, LogSourceNotMapped
from .correlation import CorrelationRule, Rule, RuleSet, parse_document
from .correlation_sql import CompiledCorrelation, compile_correlation, in_base_rule
from .errors import SigmaDuckError, UnsupportedFeature
from .mapping import IDENTITY, ColumnPath, FieldMapping
from .rule import SigmaRule, document_location, load_documents
from .sql import SQL, column_ref, literal, quote_ident
from .utc import Utc, in_utc, quotable

PARQUET_EXT = (".parquet", ".parq", ".pq")
JSON_EXT = (".jsonl", ".ndjson", ".json")
SAMPLE_SIZE = 20480  # the number of events in each JSON file that DuckDB detects the columns from


def detect_format(path: str) -> str:
    """``parquet`` or ``json`` from the file extension (globs allowed)."""
    p = path.lower()
    if p.endswith(PARQUET_EXT):
        return "parquet"
    if p.endswith(JSON_EXT) or p.endswith((".jsonl.gz", ".ndjson.gz", ".json.gz")):
        return "json"
    raise SigmaDuckError(f"cannot infer format of {path!r}; use .parquet, .jsonl, .ndjson or .json")


def _connect() -> duckdb.DuckDBPyConnection:
    """A new in-memory connection without DuckDB's progress bar: DuckDB writes it to
    stdout (also when that is a file) for queries over 2 seconds, into the JSONL matches."""
    con = duckdb.connect()
    con.execute("SET enable_progress_bar = false")
    return con


def _columns_without_empty_key(con: duckdb.DuckDBPyConnection, paths: Sequence[str]) -> dict[str, str]:
    """The columns (name to type) of JSON files with events that have an empty key, like
    ``{"": 1, "EventID": 4688}``. Empty if there is no such event.

    DuckDB 2 reads all events of such a log into one column ``json`` of maps, because a
    STRUCT cannot have a field without a name. So this lets DuckDB detect the columns once
    more, in a copy of the events that it looks at, without that key."""
    files = [file for path in paths for (file,) in con.execute("SELECT file FROM glob(?)", [path]).fetchall()]
    sample = f"(SELECT json FROM read_json_objects(?, format = 'auto') LIMIT {SAMPLE_SIZE})"
    keys = {key for file in files for (key,) in con.execute(f"SELECT DISTINCT unnest(json_keys(json)) FROM {sample}", [file]).fetchall()}
    if "" not in keys:
        return {}
    keys.remove("")
    # When the types are given, DuckDB reads only ISO dates. It also detects others, such as
    # 12-31-2026, but does not say in which format, so they are made to look like other text.
    event = "CASE WHEN list_contains(json_keys(json), '') THEN json_merge_patch(json, '{\"\": null}') ELSE json(json) END"
    event = rf"""regexp_replace(CAST({event} AS VARCHAR), '([:\[,]")(\s*\d{{1,2}}-\d{{1,2}}-\d[^"]*"[,\]}}])', '\1x\2', 'g')"""
    with tempfile.TemporaryDirectory(prefix="sigmaduck-") as folder:
        copy = str(Path(folder, "sample.json.gz"))
        with gzip.open(copy, "wt", compresslevel=1, encoding="utf-8") as out:
            for file in files:
                rows = con.execute(f"SELECT {event} FROM {sample}", [file])
                while batch := rows.fetchmany(1000):  # an event can have several MB
                    out.writelines(f"{text}\n" for (text,) in batch)
        source = f"read_json({literal(copy)}, format = 'newline_delimited', sample_size = -1, hive_partitioning = false)"
        found = con.execute(f"DESCRIBE SELECT * FROM {source}").fetchall()
    if len(found) != len(keys):
        return {}  # maps for another reason: too many different keys
    # Not in the result: names that SQL cannot refer to, and keys that differ only in case from
    # one before them. DuckDB calls such a column ``user_1``, but reads the key of the name given.
    # A key that is null in all these events can have any value later.
    return {name: "JSON" if ctype == '"NULL"' else ctype for name, ctype, *_ in found if name in keys and quotable(name)}


class Dataset:
    """A DuckDB view (default name ``events``) over one or more files / globs."""

    def __init__(self, paths: Sequence[str], con: duckdb.DuckDBPyConnection | None = None, view: str = "events", fmt: str | None = None) -> None:
        if not paths:
            raise SigmaDuckError("no data paths given")
        self.con = con if con is not None else _connect()
        self.view = view
        formats = {fmt or detect_format(p) for p in paths}
        if len(formats) != 1:
            raise SigmaDuckError("mixing Parquet and JSON inputs in one hunt is not supported")
        self.format = formats.pop()
        # Paths go through literal(): CREATE VIEW cannot take bound parameters.
        plist = "[" + ", ".join(literal(p) for p in paths) + "]"
        src = f"read_parquet({plist}, union_by_name = true)" if self.format == "parquet" else f"read_json({plist}, format = 'auto', union_by_name = true)"
        try:
            columns = self._open(src)
            if self.format == "json" and columns[0][0] == "json" and columns[0][1].startswith("MAP("):
                known = _columns_without_empty_key(self.con, paths)
                if known:
                    types = ", ".join(f"{literal(name)}: {literal(ctype)}" for name, ctype in known.items())
                    columns = self._open(f"read_json({plist}, format = 'auto', records = true, columns = {{{types}}})")
        except (duckdb.Error, OSError) as e:
            raise SigmaDuckError(f"cannot read data {list(paths)}: {e}") from e
        self._top: dict[str, tuple[str, str]] = {name.lower(): (name, ctype) for name, ctype in columns}
        self._cache: dict[ColumnPath, str | None] = {}

    def _open(self, source: str) -> list[tuple[str, str]]:
        """Point the view at ``source`` and return its columns."""
        self.con.execute(f"CREATE OR REPLACE VIEW {quote_ident(self.view)} AS SELECT * FROM {source}")
        return [(str(r[0]), str(r[1])) for r in self.con.execute(f"DESCRIBE {quote_ident(self.view)}").fetchall()]

    @classmethod
    def from_relation(cls, con: duckdb.DuckDBPyConnection, view: str) -> Dataset:
        """Wrap an existing table/view (used by tests and the Python API)."""
        self = cls.__new__(cls)
        self.con = con
        self.view = view
        self.format = "table"
        desc = con.execute(f"DESCRIBE {quote_ident(view)}").fetchall()
        self._top = {str(r[0]).lower(): (str(r[0]), str(r[1])) for r in desc}
        self._cache = {}
        return self

    # -- Schema protocol -------------------------------------------------------------

    @property
    def columns(self) -> list[tuple[str, str]]:
        return list(self._top.values())

    def column_type(self, path: ColumnPath) -> str | None:
        if len(path) == 1:
            hit = self._top.get(path[0].lower())
            return hit[1] if hit else None
        if path not in self._cache:
            if path[0].lower() not in self._top:
                self._cache[path] = None
            else:
                try:
                    r = self.con.execute(f"DESCRIBE SELECT {column_ref(path)} FROM {quote_ident(self.view)}").fetchall()
                    self._cache[path] = str(r[0][1])
                except duckdb.Error:
                    self._cache[path] = None
        return self._cache[path]

    def string_columns(self) -> list[ColumnPath]:
        return [(name,) for name, typ in self._top.values() if typ.upper() == "VARCHAR" and quotable(name)]

    def is_empty(self) -> bool:
        try:
            return self.con.execute(f"SELECT 1 FROM {quote_ident(self.view)} LIMIT 1").fetchone() is None
        except duckdb.Error:  # an event that cannot be read
            return False

    def count(self) -> int:
        row = self.con.execute(f"SELECT count(*) FROM {quote_ident(self.view)}").fetchone()
        return int(row[0]) if row else 0


# ---------------------------------------------------------------------------------


@dataclass
class RuleLoadFailure:
    path: str
    error: str
    feature: str | None = None
    names: tuple[str, ...] = ()  # the rule's id and name, if the file could be read that far


def iter_rule_files(paths: Iterable[str | Path]) -> Iterator[Path]:
    for p in paths:
        p = Path(p)
        if p.is_dir():
            yield from sorted(x for x in p.rglob("*") if x.suffix in (".yml", ".yaml") and x.is_file())
        elif p.is_file():
            yield p
        else:
            raise SigmaDuckError(f"rule path {str(p)!r} does not exist")


def iter_rules(paths: Iterable[str | Path]) -> Iterator[tuple[str, Any, Rule | SigmaDuckError]]:
    """``(location, YAML document, its rule or the reason why it cannot be loaded)`` for
    every document in the given files and directories. If a file is not valid YAML, there
    is one item for it, without a document."""
    for f in iter_rule_files(paths):
        try:
            docs = load_documents(f.read_bytes(), str(f))  # PyYAML finds out the encoding
        except SigmaDuckError as e:
            yield str(f), None, e
            continue
        for i, doc in enumerate(docs, 1):
            document = i if len(docs) > 1 else None
            result: Rule | SigmaDuckError
            try:
                result = parse_document(doc, str(f), document)
            except SigmaDuckError as e:
                result = e
            yield document_location(str(f), document), doc, result


def load_failure(location: str, doc: Any, e: SigmaDuckError) -> RuleLoadFailure:
    names = tuple(str(doc[k]) for k in ("id", "name") if doc.get(k) is not None) if isinstance(doc, dict) else ()
    return RuleLoadFailure(location, str(e), e.feature if isinstance(e, UnsupportedFeature) else None, names)


def load_rules(paths: Iterable[str | Path]) -> tuple[list[Rule], list[RuleLoadFailure]]:
    """Every rule in the given files and directories, detection rules and correlation
    rules. A file may hold several YAML documents; one that cannot be loaded does not
    affect the others. References of correlations are resolved later, so the rules they
    refer to may be in any of the files."""
    rules: list[Rule] = []
    failures: list[RuleLoadFailure] = []
    for location, doc, result in iter_rules(paths):
        if isinstance(result, SigmaDuckError):
            failures.append(load_failure(location, doc, result))
        else:
            rules.append(result)
    return rules, failures


def reference_rules(rules: Iterable[Rule], failures: Iterable[RuleLoadFailure] = ()) -> RuleSet:
    """The rules that correlations can refer to. A reference to one of the ``failures``
    of :func:`load_rules` is an error that says why the rule could not be loaded."""
    return RuleSet(rules, {name: f.error for f in failures for name in f.names})


NO_COLUMNS = "cannot match: referenced columns absent from data"


@dataclass
class RuleStatus:
    rule: Rule
    status: str  # "run" | "base" (only used by correlation rules) | "skipped" | "unsupported" | "error"
    reason: str = ""
    matches: int = 0
    missing_columns: list[str] = field(default_factory=list)
    found_columns: list[str] = field(default_factory=list)


@dataclass
class Match:
    rule: SigmaRule
    event: dict[str, Any]


@dataclass
class AggregateMatch:
    """A group (and time window) for which an aggregation rule's condition holds.

    ``group`` maps the Sigma group-by field to its value (empty without ``by``);
    ``value`` is the aggregate compared in the condition; ``window_start`` and
    ``window_end`` (UTC, end exclusive) are None when the rule has no timeframe."""

    rule: SigmaRule
    condition: str
    group: dict[str, Any]
    value: Any
    event_count: int
    window_start: Any = None
    window_end: Any = None


@dataclass
class CorrelationMatch:
    """A group and time window for which a correlation rule matches.

    ``window_start`` and ``window_end`` (UTC) are the times of its first and last event.
    ``value`` is the count that the condition is about: events, distinct values or rules;
    ``event_count`` and ``events_by_rule`` count the events in the window. ``group`` maps
    the names in ``group-by`` to their values (empty without it)."""

    rule: CorrelationRule
    condition: str
    group: dict[str, Any]
    value: int
    event_count: int
    events_by_rule: dict[str, int]
    window_start: Any
    window_end: Any


@dataclass
class HuntResult:
    statuses: list[RuleStatus]
    load_failures: list[RuleLoadFailure]
    elapsed_s: float
    queries: int

    @property
    def total_matches(self) -> int:
        return sum(s.matches for s in self.statuses)

    def by_status(self, status: str) -> list[RuleStatus]:
        return [s for s in self.statuses if s.status == status]

    @property
    def no_columns_found(self) -> bool:
        """Whether rules were skipped because the data lacks their columns, and no other rule
        found a column that it names. Such a rule can still run: keywords are searched in any
        text, and ``not selection`` is true for every event if the selection has no column."""
        found = any(s.found_columns for s in self.statuses if s.status not in ("skipped", "base"))
        return not found and any(s.reason == NO_COLUMNS for s in self.statuses)


def regex_errors(con: duckdb.DuckDBPyConnection, compiled: Sequence[CompiledRule | CompiledCorrelation]) -> list[str | None]:
    """For each rule, a regular expression in its SQL that DuckDB rejects and why, or None.

    DuckDB uses RE2, which has no lookaround and no backreferences. A rejected pattern is an
    error of the whole query, so one such rule would end a hunt."""
    patterns = list(dict.fromkeys(p for c in compiled for p in c.regexes))
    rejected: dict[str, str] = {}
    if patterns:
        con = con.cursor()  # an error would abort an open transaction of the caller
        try:  # one query for all is several times as fast as one for each
            con.execute("SELECT count(*) FROM (SELECT unnest(?) AS p) WHERE regexp_matches('', p)", [patterns]).fetchall()
        except duckdb.Error:
            for p in patterns:
                try:
                    con.execute("SELECT regexp_matches('', ?)", [p]).fetchall()
                except duckdb.Error as e:
                    rejected[p] = str(e).splitlines()[0]
    return [_regex_error(c, rejected) for c in compiled]


def _regex_error(c: CompiledRule | CompiledCorrelation, rejected: dict[str, str]) -> str | None:
    if rejected.keys().isdisjoint(c.regexes):
        return None
    used = c.query().params()  # a part that cannot match, because a column is missing, is not in the SQL
    for rule in c.base if isinstance(c, CompiledCorrelation) else [c]:
        for p in rule.regexes:
            if p in rejected and p in used:
                where = f"{in_base_rule(rule.rule)}: " if rule is not c else ""
                return f"{where}DuckDB rejects the regular expression {p!r}: {rejected[p]}"
    return None


def compile_for_dataset(
    rules: Sequence[Rule], dataset: Dataset, mapping: FieldMapping = IDENTITY, references: RuleSet | None = None
) -> tuple[list[CompiledRule | CompiledCorrelation], list[RuleStatus]]:
    """Compile every rule against the dataset's schema. Returns (runnable, statuses).
    Correlations can refer to the rules in ``references``, by default ``rules``."""
    compiler = Compiler(mapping, schema=dataset)
    references = references or RuleSet(rules)
    candidates: list[tuple[CompiledRule | CompiledCorrelation, RuleStatus]] = []
    statuses: list[RuleStatus] = []
    for r in rules:
        c: CompiledRule | CompiledCorrelation
        try:
            c = compile_correlation(compiler, references.resolve(r)) if isinstance(r, CorrelationRule) else compiler.compile(r)
        except LogSourceNotMapped as e:
            statuses.append(RuleStatus(r, "skipped", str(e)))
            continue
        except UnsupportedFeature as e:
            statuses.append(RuleStatus(r, "unsupported", str(e)))
            continue
        except SigmaDuckError as e:
            statuses.append(RuleStatus(r, "error", str(e)))
            continue
        missing = sorted(".".join(p) for p in c.missing_columns)
        found = sorted(".".join(p) for p in c.columns if dataset.column_type(p) is not None)
        if c.always_false:
            statuses.append(RuleStatus(r, "skipped", NO_COLUMNS, missing_columns=missing, found_columns=found))
            continue
        statuses.append(RuleStatus(r, "run", missing_columns=missing, found_columns=found))
        candidates.append((c, statuses[-1]))
    for (_, st), error in zip(candidates, regex_errors(dataset.con, [c for c, _ in candidates]), strict=True):
        if error is not None:
            st.status, st.reason = "error", error
    return [c for c, st in candidates if st.status == "run"], statuses


def batch_query(compiled: Sequence[CompiledRule], view: str) -> SQL:
    """One scan for many rules: the WHERE is the OR of all rules, and a list column
    records which rules matched each returned row."""
    hits = SQL.join(", ", (SQL("CASE WHEN ", c.where_flat(), f" THEN {i} END") for i, c in enumerate(compiled)))
    where = SQL.join("\n   OR ", (SQL("(", c.where_flat(), ")") for c in compiled))
    return SQL("SELECT [", hits, f"] AS {quote_ident(HIT_COLUMN)}, *\nFROM {quote_ident(view)}\nWHERE ", where)


SOURCE_FLAG = "__sigmaduck_source_{}"


def source_groups(compiled: Sequence[CompiledRule]) -> list[list[CompiledRule]]:
    """Group rules that share the same log-source conditions (for example every
    process_creation rule), keeping the original rule order inside each group."""
    groups: dict[tuple[SQL, ...], list[CompiledRule]] = {}
    for c in compiled:
        groups.setdefault(tuple(p.condition_sql() for p in c.parts), []).append(c)
    return list(groups.values())


def prefilter_query(compiled: Sequence[CompiledRule], view: str) -> SQL:
    """Like :func:`batch_query`, but each log-source condition is evaluated once per
    row instead of once per rule.

    Rows are first filtered by the OR of the chunk's source conditions (DuckDB can
    push that into the scan), and rules then only evaluate their own detection logic.
    With one source condition (the usual case, a chunk from :func:`source_groups`) the
    rules use their bodies directly. With several, each condition becomes a boolean
    column and a rule matches where ``(source_i AND body_i) OR ...``, which is
    exactly the rule's compiled expression, so a row is never counted twice.
    """
    conds: list[SQL] = []
    for c in compiled:
        for p in c.parts:
            cs = p.condition_sql()
            if cs not in conds:
                conds.append(cs)
    single = len(conds) == 1

    def rule_expr(c: CompiledRule) -> SQL:
        if single:
            return SQL.join(" OR ", (SQL("(", p.body_sql(), ")") for p in c.parts))
        return SQL.join(" OR ", (SQL(f"({quote_ident(SOURCE_FLAG.format(conds.index(p.condition_sql())))} AND ", p.body_sql(), ")") for p in c.parts))

    hits = SQL.join(", ", (SQL("CASE WHEN ", rule_expr(c), f" THEN {i} END") for i, c in enumerate(compiled)))
    where = SQL.join("\n   OR ", (SQL("(", rule_expr(c), ")") for c in compiled))
    select = SQL("SELECT [", hits, f"] AS {quote_ident(HIT_COLUMN)}, *")
    if single:
        return SQL(select, f"\nFROM {quote_ident(view)}\nWHERE ", conds[0], " AND (", where, ")")
    flag_names = [quote_ident(SOURCE_FLAG.format(j)) for j in range(len(conds))]
    flags = SQL.join(", ", (SQL(cs, f" AS {name}") for cs, name in zip(conds, flag_names, strict=True)))
    return SQL(
        select,
        f" EXCLUDE ({', '.join(flag_names)})\nFROM (SELECT *, ",
        flags,
        f" FROM {quote_ident(view)} WHERE ",
        SQL.join(" OR ", conds),
        ")\nWHERE ",
        where,
    )


def aggregate_query(c: CompiledRule, view: str, prefilter: bool = True) -> SQL:
    """The query for an aggregation rule. With ``prefilter``, the matching events are
    selected like a one-rule :func:`prefilter_query` (log-source condition first, then
    the rule body) before they are grouped."""
    if not prefilter:
        return c.aggregate_query(view)
    rows = SQL(f"SELECT * EXCLUDE ({quote_ident(HIT_COLUMN)})\nFROM (", prefilter_query([c], view), ")")
    return c.aggregate_query(view, rows=rows)


def correlation_query(c: CompiledCorrelation, view: str, prefilter: bool = True) -> SQL:
    """The query for a correlation rule. With ``prefilter``, the events of all its base
    rules are selected like a :func:`prefilter_query`: log-source conditions first."""
    return c.query(view, prefilter_query if prefilter else None)


def _events(dataset: Dataset, q: SQL, zoned: dict[str, Utc], chunk: int = 10_000) -> Iterator[dict[str, Any]]:
    """Run a query that returns events with all their columns. Those in ``zoned`` have
    times with a time zone."""
    if zoned:
        columns = ", ".join(f"{utc.sql} AS {quote_ident(name)}" for name, utc in zoned.items())
        q = SQL(f"SELECT * REPLACE ({columns})\nFROM (\n", q, "\n)")
    cur = dataset.con.execute(q.text(), q.params())
    cols = [d[0] for d in cur.description or []]
    while True:
        batch = cur.fetchmany(chunk)
        if not batch:
            return
        for row in batch:
            ev = dict(zip(cols, row, strict=True))
            for name, utc in zoned.items():
                ev[name] = utc.read(ev[name])
            yield ev


def hunt(
    dataset: Dataset,
    rules: Sequence[Rule],
    mapping: FieldMapping = IDENTITY,
    on_match: Callable[[Match], None] | None = None,
    mode: str = "batch",
    batch_size: int = 10,
    load_failures: Sequence[RuleLoadFailure] = (),
    prefilter: bool = True,
    on_aggregate: Callable[[AggregateMatch], None] | None = None,
    on_correlation: Callable[[CorrelationMatch], None] | None = None,
    library: Sequence[Rule] = (),
) -> HuntResult:
    """Run ``rules`` over ``dataset``. ``on_match`` is called once per (event, rule);
    ``on_aggregate`` once per group (and time window) reported by an aggregation rule
    (``| count() by ...``); ``on_correlation`` once per match of a correlation rule. A
    rule's ``matches`` count is events, groups or correlation matches, respectively.

    Correlations can refer to rules in ``rules`` and in ``library``; those in ``library``
    are not run on their own. Neither is a rule in ``rules`` that one of its correlations
    refers to, unless the correlation says ``generate: true``: its status is ``base``.

    ``mode="batch"`` evaluates up to ``batch_size`` rules per table scan;
    ``mode="per-rule"`` issues one query per rule (useful for comparison/benchmarks).
    Aggregation and correlation rules always run as one query each, after the other
    rules; a correlation evaluates all the rules it is built on in one scan.

    With ``prefilter`` (batch mode only), rules are grouped by log source and each
    scan checks the source condition once per row before evaluating the rules' own
    logic. Matches are the same as without it; only their order differs (grouped by
    log source instead of by rule order).
    """
    if mode not in ("batch", "per-rule"):
        raise ValueError(f"unknown mode {mode!r}")
    t0 = time.perf_counter()
    references = reference_rules([*rules, *library], load_failures)
    runnable, statuses = compile_for_dataset(rules, dataset, mapping, references)
    status_of = {id(s.rule): s for s in statuses}
    for r in references.building_blocks(rules):
        st = status_of.get(id(r))
        if st is not None and st.status in ("run", "error"):  # its error is one of the correlation
            st.status, st.reason = "base", "only used by correlation rules"
    runnable = [c for c in runnable if status_of[id(c.rule)].status == "run"]
    compiled = [c for c in runnable if isinstance(c, CompiledRule) and c.aggregation is None]
    columns = {name: in_utc(quote_ident(name), ctype) for name, ctype in dataset.columns if quotable(name)}
    zoned = {name: utc for name, utc in columns.items() if utc.sql != quote_ident(name)}
    queries = 0
    if mode == "per-rule":
        for c in compiled:
            queries += 1
            st = status_of[id(c.rule)]
            for ev in _events(dataset, c.query(dataset.view), zoned):
                st.matches += 1
                if on_match:
                    on_match(Match(c.rule, ev))
    else:
        size = max(1, batch_size)
        groups = source_groups(compiled) if prefilter else [list(compiled)]
        chunks = [g[i : i + size] for g in groups for i in range(0, len(g), size)]
        for chunk in chunks:
            q = prefilter_query(chunk, dataset.view) if prefilter else batch_query(chunk, dataset.view)
            queries += 1
            for ev in _events(dataset, q, zoned):
                hit_ids = [h for h in ev.pop(HIT_COLUMN) if h is not None]
                for h in hit_ids:
                    rule = chunk[h].rule
                    status_of[id(rule)].matches += 1
                    if on_match:
                        on_match(Match(rule, ev))
    filtered = prefilter and mode == "batch"
    for a in runnable:
        if isinstance(a, CompiledCorrelation) or a.aggregation is None:
            continue
        q = aggregate_query(a, dataset.view, filtered)
        cur = dataset.con.execute(q.text(), q.params())
        queries += 1
        st = status_of[id(a.rule)]
        for row in cur.fetchall():
            st.matches += 1
            if on_aggregate:
                start, end, group, value, count = a.aggregation.unpack(row)
                on_aggregate(AggregateMatch(a.rule, a.aggregation.spec.text, group, value, count, start, end))
    for k in runnable:
        if not isinstance(k, CompiledCorrelation):
            continue
        q = correlation_query(k, dataset.view, filtered)
        cur = dataset.con.execute(q.text(), q.params())
        queries += 1
        st = status_of[id(k.rule)]
        for row in cur.fetchall():
            st.matches += 1
            if on_correlation:
                start, end, group, value, count, by_rule = k.unpack(row)
                on_correlation(CorrelationMatch(k.rule, k.rule.text, group, value, count, by_rule, start, end))
    return HuntResult(statuses, list(load_failures), time.perf_counter() - t0, queries)
