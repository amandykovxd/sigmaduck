"""Measure how much of a Sigma rule corpus compiles -- and actually runs -- in DuckDB.

For each rule (a file can hold several) the report records one outcome:

* ``ok``          parsed, compiled, and the generated SQL executed in DuckDB against a
                  one-row table containing every referenced column (this catches
                  e.g. regexes that RE2 rejects)
* ``unsupported`` valid Sigma, but uses a feature sigmaduck does not implement
* ``invalid``     the rule (or a value in it) is not valid for sigmaduck's parser
* ``sql-error``   compiled, but DuckDB rejected the SQL (a sigmaduck bug or an
                  engine limitation such as an RE2-incompatible regex)

A correlation rule is compiled together with the rules it refers to, which can be in any
of the files, and shares their problems.
"""

from __future__ import annotations

import json
from collections import Counter
from collections.abc import Iterable, Sequence
from dataclasses import asdict, dataclass, field, replace
from pathlib import Path

import duckdb

from .compiler import CompiledRule, Compiler
from .correlation import CorrelationRule
from .correlation_sql import CompiledCorrelation, compile_correlation
from .errors import SigmaDuckError, UnsupportedFeature
from .mapping import IDENTITY, ColumnPath, FieldMapping
from .sql import quote_ident

# Keyword (full-text) detections need to know which column(s) to search. Without
# data there is no schema, so coverage compiles them against this placeholder column.
COVERAGE_KEYWORD_COLUMN: ColumnPath = ("_raw",)
# Likewise for aggregation timeframes and correlations, when the mapping names no
# timestamp column.
COVERAGE_TIMESTAMP_COLUMN: ColumnPath = ("_time",)


@dataclass
class RuleOutcome:
    path: str
    outcome: str
    feature: str | None = None
    detail: str = ""
    correlation: bool = False


@dataclass
class CoverageReport:
    outcomes: list[RuleOutcome] = field(default_factory=list)

    @property
    def total(self) -> int:
        return len(self.outcomes)

    def count(self, outcome: str) -> int:
        return sum(1 for o in self.outcomes if o.outcome == outcome)

    @property
    def percent_ok(self) -> float:
        return 100.0 * self.count("ok") / self.total if self.total else 0.0

    @property
    def correlation_rules(self) -> tuple[int, int]:
        """How many correlation rules there are, and how many of them are ok."""
        found = [o for o in self.outcomes if o.correlation]
        return len(found), sum(1 for o in found if o.outcome == "ok")

    def features(self) -> Counter[str]:
        return Counter(o.feature or o.outcome for o in self.outcomes if o.outcome != "ok")

    def to_json(self) -> str:
        correlations, correlations_ok = self.correlation_rules
        return json.dumps(
            {
                "total": self.total,
                "ok": self.count("ok"),
                "percent_ok": round(self.percent_ok, 2),
                "by_outcome": {k: self.count(k) for k in ("ok", "unsupported", "invalid", "sql-error")},
                "correlation_rules": {"total": correlations, "ok": correlations_ok},
                "failures_by_feature": dict(self.features().most_common()),
                "failures": [asdict(o) for o in self.outcomes if o.outcome != "ok"],
            },
            indent=2,
        )

    def to_text(self, top: int = 30, markdown: bool = False) -> str:
        lines: list[str] = []
        ok = self.count("ok")
        correlations, correlations_ok = self.correlation_rules
        if markdown:
            lines.append(f"**{ok} / {self.total} rules ({self.percent_ok:.2f}%) compiled and executed in DuckDB.**\n")
            if correlations:
                lines.append(f"Of these, {correlations_ok} / {correlations} correlation rules.\n")
            lines.append("| outcome | rules |\n|---|---:|")
            for k in ("ok", "unsupported", "invalid", "sql-error"):
                lines.append(f"| {k} | {self.count(k)} |")
            lines.append("\n| reason (not ok) | rules |\n|---|---:|")
            for feat, n in self.features().most_common(top):
                lines.append(f"| `{feat}` | {n} |")
        else:
            lines.append(f"{ok}/{self.total} rules OK ({self.percent_ok:.2f}%)")
            if correlations:
                lines.append(f"  {'correlation':12s} {correlations_ok}/{correlations} OK")
            for k in ("unsupported", "invalid", "sql-error"):
                lines.append(f"  {k:12s} {self.count(k)}")
            if self.features():
                lines.append("reasons:")
                for feat, n in self.features().most_common(top):
                    lines.append(f"  {n:5d}  {feat}")
        return "\n".join(lines)


def _validate(con: duckdb.DuckDBPyConnection, compiled_sql: str, params: Sequence[object], columns: Iterable[ColumnPath]) -> None:
    """Execute the query against a one-row table with every referenced column."""
    names = sorted({p[0] for p in columns} | {COVERAGE_KEYWORD_COLUMN[0]})
    cols = ", ".join(f"'x' AS {quote_ident(n)}" for n in names)
    con.execute(f"CREATE OR REPLACE TEMP TABLE events AS SELECT {cols}")
    con.execute(compiled_sql, list(params)).fetchall()


def _first_rejected_regex(con: duckdb.DuckDBPyConnection, patterns: Iterable[str]) -> str | None:
    """DuckDB uses RE2 (no lookaround, no backreferences); report the first pattern it rejects."""
    for p in patterns:
        try:
            con.execute("SELECT regexp_matches('', ?)", [p]).fetchall()
        except duckdb.Error as e:
            return f"{p!r}: {str(e).splitlines()[0]}"
    return None


def run_coverage(paths: Iterable[str | Path], mapping: FieldMapping = IDENTITY, execute: bool = True) -> CoverageReport:
    from .engine import iter_rules, load_failure, reference_rules

    report = CoverageReport()
    if mapping.timestamp is None:
        mapping = replace(mapping, timestamp=COVERAGE_TIMESTAMP_COLUMN)
    compiler = Compiler(mapping, schema=None, keyword_fields=[COVERAGE_KEYWORD_COLUMN])
    con = duckdb.connect()
    loaded = list(iter_rules(paths))
    references = reference_rules(
        [r for _, _, r in loaded if not isinstance(r, SigmaDuckError)],
        [load_failure(path, doc, e) for path, doc, e in loaded if isinstance(e, SigmaDuckError)],
    )
    for path, doc, rule in loaded:
        correlation = isinstance(doc, dict) and "correlation" in doc
        compiled: CompiledRule | CompiledCorrelation
        try:
            if isinstance(rule, SigmaDuckError):
                raise rule
            compiled = compile_correlation(compiler, references.resolve(rule)) if isinstance(rule, CorrelationRule) else compiler.compile(rule)
        except UnsupportedFeature as e:
            report.outcomes.append(RuleOutcome(path, "unsupported", e.feature, e.detail, correlation))
            continue
        except SigmaDuckError as e:
            report.outcomes.append(RuleOutcome(path, "invalid", type(e).__name__, str(e), correlation))
            continue
        if execute:
            bad_re = _first_rejected_regex(con, compiled.regexes)
            if bad_re is not None:
                report.outcomes.append(RuleOutcome(path, "sql-error", "duckdb:regex-rejected-by-re2", bad_re, correlation))
                continue
            q = compiled.query("events")
            try:
                _validate(con, q.text(), q.params(), compiled.columns)
            except duckdb.Error as e:
                msg = str(e).splitlines()[0]
                report.outcomes.append(RuleOutcome(path, "sql-error", "duckdb:" + type(e).__name__, msg, correlation))
                continue
        report.outcomes.append(RuleOutcome(path, "ok", correlation=correlation))
    return report
