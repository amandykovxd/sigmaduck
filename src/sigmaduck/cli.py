"""Command-line interface: ``sigmaduck compile | hunt | coverage | mappings``."""

from __future__ import annotations

import argparse
import base64
import datetime
import decimal
import json
import sys
import uuid
from collections.abc import Sequence
from dataclasses import replace
from typing import Any, TextIO

import duckdb

from . import __version__
from .compiler import CompiledRule, Compiler
from .correlation import CorrelationRule, Rule
from .correlation_sql import CompiledCorrelation, compile_correlation
from .coverage import run_coverage
from .engine import NO_COLUMNS, AggregateMatch, CorrelationMatch, Dataset, Match, hunt, load_rules, reference_rules, regex_errors
from .errors import SigmaDuckError
from .json_columns import SAMPLE_SIZE
from .mapping import IDENTITY, FieldMapping, builtin_mappings, load_mapping


def _json_default(o: Any) -> Any:
    if isinstance(o, (datetime.datetime, datetime.date, datetime.time)):
        return o.isoformat()
    if isinstance(o, (decimal.Decimal, uuid.UUID, datetime.timedelta)):
        return str(o)
    if isinstance(o, (bytes, bytearray)):
        return base64.b64encode(bytes(o)).decode("ascii")
    return str(o)


def _mapping(arg: str | None, timestamp: str | None = None) -> FieldMapping:
    mapping = IDENTITY if arg is None else load_mapping(arg)
    return mapping if timestamp is None else replace(mapping, timestamp=(timestamp,))


def _comment(text: str) -> str:
    """An SQL comment. The text can come from a rule, so it must stay on its line."""
    return f"-- {' '.join(text.split())}\n"


def _title(rule: Rule) -> str:
    return rule.title + (f" ({rule.id})" if rule.id else "")


def _sample(dataset: Dataset) -> str:
    """The events that the columns come from, unless these are all events."""
    return f"the first {dataset.sample_size:,} events of each file" if dataset.sample_size else ""


def cmd_compile(ns: argparse.Namespace, out: TextIO) -> int:
    mapping = _mapping(ns.mapping, ns.timestamp)
    schema = Dataset(ns.data, sample_size=ns.sample_size) if ns.data else None
    for warning in schema.warnings if schema else ():
        print(f"[sigmaduck] warning: {warning}", file=sys.stderr)
    con = schema.con if schema is not None else duckdb.connect()
    compiler = Compiler(mapping, schema=schema, keyword_fields=[(k,) for k in ns.keyword_field] if ns.keyword_field else None)
    rules: list[Rule] = []
    errors: list[str] = []
    library, failures = load_rules(ns.library)
    for path in ns.rules:
        try:
            loaded, failed = load_rules([path])
        except (SigmaDuckError, OSError) as e:
            errors.append(f"{path}: {e}")
            continue
        rules += loaded
        failures += failed
        errors += [f"{f.path}: {f.error}" for f in failed]
    references = reference_rules([*rules, *library], failures)
    hidden = {id(r) for r in references.building_blocks(rules)}
    first = True
    for rule in rules:
        if id(rule) in hidden:
            continue
        compiled: CompiledRule | CompiledCorrelation
        try:
            compiled = compile_correlation(compiler, references.resolve(rule)) if isinstance(rule, CorrelationRule) else compiler.compile(rule)
            if error := regex_errors(con, [compiled])[0]:
                raise SigmaDuckError(error)
        except SigmaDuckError as e:
            errors.append(f"{rule.location}: {e}")
            continue
        if not first:
            out.write("\n")
        first = False
        q = compiled.query(ns.table)
        out.write(_comment(_title(rule)))
        if isinstance(compiled, CompiledCorrelation):
            out.write(_comment(f"correlation: {compiled.rule.text}; one row per match"))
            out.write(_comment(f"built on: {', '.join(_title(c.rule) for c in compiled.base)}"))
        elif compiled.aggregation is not None:
            agg = compiled.aggregation
            window = f", in fixed {compiled.rule.timeframe} windows from 1970-01-01 00:00 UTC" if agg.timeframe is not None else ""
            out.write(_comment(f"aggregation: {agg.spec.text}{window}; one row per group"))
        if compiled.missing_columns:
            where = (schema and _sample(schema)) or "data"
            out.write(_comment(f"columns not in {where} (treated as no match): " + ", ".join(".".join(p) for p in sorted(compiled.missing_columns))))
        if ns.params:
            out.write(q.text() + ";\n")
            out.write("-- params: " + json.dumps(q.params(), ensure_ascii=False) + "\n")
        else:
            out.write(q.inline() + ";\n")
    for error in errors:
        print(error, file=sys.stderr)
    return 1 if errors else 0


def cmd_hunt(ns: argparse.Namespace, out: TextIO) -> int:
    mapping = _mapping(ns.mapping, ns.timestamp)
    rules, failures = load_rules(ns.rules)
    library, library_failures = load_rules(ns.library)
    failures += library_failures
    if ns.level:
        order = ["informational", "low", "medium", "high", "critical"]
        floor = order.index(ns.level)
        loaded, rules = rules, []
        for r in loaded:  # a correlation can refer to rules of any level
            (rules if r.level in order and order.index(r.level) >= floor else library).append(r)
    dataset = Dataset(ns.data, sample_size=ns.sample_size)
    sink = open(ns.output, "w", encoding="utf-8") if ns.output else out  # noqa: SIM115
    counts: dict[str, int] = {}

    def emit(rule: Rule, key: str, value: Any) -> None:
        if ns.format == "jsonl":
            rec = {"rule": {"id": rule.id, "title": rule.title, "level": rule.level}, key: value}
            sink.write(json.dumps(rec, default=_json_default, ensure_ascii=False) + "\n")
        counts[rule.display_id] = counts.get(rule.display_id, 0) + 1

    def on_match(m: Match) -> None:
        emit(m.rule, "event", m.event)

    def on_aggregate(m: AggregateMatch) -> None:
        emit(
            m.rule,
            "aggregation",
            {
                "condition": m.condition,
                "group": m.group,
                "window_start": m.window_start,
                "window_end": m.window_end,
                "value": m.value,
                "event_count": m.event_count,
            },
        )

    def on_correlation(m: CorrelationMatch) -> None:
        emit(
            m.rule,
            "correlation",
            {
                "condition": m.condition,
                "group": m.group,
                "window_start": m.window_start,
                "window_end": m.window_end,
                "value": m.value,
                "event_count": m.event_count,
                "events_by_rule": m.events_by_rule,
            },
        )

    try:
        res = hunt(
            dataset,
            rules,
            mapping,
            on_match=on_match,
            on_aggregate=on_aggregate,
            on_correlation=on_correlation,
            library=library,
            mode=ns.mode,
            batch_size=ns.batch_size,
            load_failures=failures,
            prefilter=not ns.no_prefilter,
        )
    finally:
        if ns.output:
            sink.close()
    if ns.format == "table":
        hits = [s for s in res.statuses if s.matches]
        hits.sort(key=lambda s: (-s.matches, s.rule.title))
        w = max([len("rule")] + [len(s.rule.title[:80]) for s in hits])
        out.write(f"{'matches':>8}  {'level':<13} {'rule':<{w}}  id\n")
        for s in hits:
            out.write(f"{s.matches:>8}  {(s.rule.level or '-'):<13} {s.rule.title[:80]:<{w}}  {s.rule.id or '-'}\n")
    err = sys.stderr
    run, base = res.by_status("run"), res.by_status("base")
    print(
        f"[sigmaduck] {len(run)} rules run in {res.queries} queries, {res.total_matches} matches, "
        f"{res.elapsed_s:.2f}s; {f'only used by correlations {len(base)}, ' if base else ''}"
        f"skipped {len(res.by_status('skipped'))}, unsupported {len(res.by_status('unsupported'))}, "
        f"errors {len(res.by_status('error'))}, unparseable files {len(res.load_failures)}",
        file=err,
    )
    for warning in dataset.warnings:
        print(f"[sigmaduck] warning: {warning}", file=err)
    sample = _sample(dataset)
    if res.no_columns_found:
        names = ", ".join(name if name.isprintable() else repr(name) for name, _ in dataset.columns)
        found = "The data has no events" if dataset.is_empty() else f"Columns in {sample or 'the data'}: {names if len(names) <= 500 else names[:500] + ' ...'}"
        print(f"[sigmaduck] warning: no rule found the columns it needs. {found}", file=err)
    elif sample and (missing := [s for s in res.statuses if s.missing_columns]):
        skipped = sum(s.reason == NO_COLUMNS for s in missing)
        print(f"[sigmaduck] warning: {len(missing)} rules need columns that are not in {sample} (see --sample-size), {skipped} of them were skipped", file=err)
    for s in res.statuses:
        if s.status == "error" or (ns.verbose and s.status != "run"):
            print(f"  {s.status:11s} {s.rule.location}: {s.reason}", file=err)
    if ns.verbose:
        for f in res.load_failures:
            print(f"  load-fail   {f.path}: {f.error}", file=err)
    return 0


def cmd_coverage(ns: argparse.Namespace, out: TextIO) -> int:
    report = run_coverage(ns.rules, _mapping(ns.mapping), execute=not ns.no_execute)
    if ns.format == "json":
        out.write(report.to_json() + "\n")
    else:
        out.write(report.to_text(top=ns.top, markdown=ns.format == "markdown") + "\n")
    if ns.min_percent is not None and report.percent_ok < ns.min_percent:
        print(f"coverage {report.percent_ok:.2f}% is below --min-percent {ns.min_percent}", file=sys.stderr)
        return 1
    return 0


def cmd_mappings(ns: argparse.Namespace, out: TextIO) -> int:
    for name in builtin_mappings():
        m = load_mapping(name)
        out.write(f"{name}: {m.description}\n")
    return 0


TIMESTAMP_HELP = "column with the event time, for aggregation timeframes and correlations (overrides the mapping)"
LIBRARY_HELP = "rule file or directory that correlation rules can refer to; its rules are not run on their own (repeatable)"
SAMPLE_SIZE_HELP = (
    "take the columns of JSON logs from the first N events of each file: faster, but misses fields that appear later "
    f"(default: from all events, or the first {SAMPLE_SIZE:,} if a log has so many different keys that it would take more than about 10 s per GB)"
)


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="sigmaduck", description="Compile Sigma rules to DuckDB SQL and hunt over JSONL/Parquet logs.")
    p.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    sub = p.add_subparsers(dest="command", required=True)

    c = sub.add_parser("compile", help="print the SQL for one or more rules")
    c.add_argument("rules", nargs="+", help="rule file(s); rules that a correlation refers to are not printed on their own")
    c.add_argument("--mapping", "-m", help="mapping YAML file or built-in name (see 'sigmaduck mappings')")
    c.add_argument("--data", "-d", action="append", help="compile against the schema of these files (column types, missing columns)")
    c.add_argument("--sample-size", type=int, metavar="N", help=SAMPLE_SIZE_HELP)
    c.add_argument("--table", default="events", help="table name used in FROM (default: events)")
    c.add_argument("--keyword-field", action="append", help="column(s) searched by keyword detections")
    c.add_argument("--timestamp", help=TIMESTAMP_HELP)
    c.add_argument("--library", "-l", action="append", default=[], help=LIBRARY_HELP)
    c.add_argument("--params", action="store_true", help="print '?' placeholders plus a JSON parameter list instead of inlined literals")
    c.set_defaults(func=cmd_compile)

    h = sub.add_parser("hunt", help="run rules over JSONL / Parquet files")
    h.add_argument("--rules", "-r", action="append", required=True, help="rule file or directory (repeatable)")
    h.add_argument("--data", "-d", action="append", required=True, help="data file or glob, .parquet / .jsonl / .ndjson / .json (repeatable)")
    h.add_argument("--sample-size", type=int, metavar="N", help=SAMPLE_SIZE_HELP)
    h.add_argument("--mapping", "-m", help="mapping YAML file or built-in name")
    h.add_argument("--timestamp", help=TIMESTAMP_HELP)
    h.add_argument("--library", "-l", action="append", default=[], help=LIBRARY_HELP)
    h.add_argument(
        "--format",
        "-f",
        choices=["jsonl", "table", "none"],
        default="jsonl",
        help="jsonl: one line per (event, rule) match, per group for aggregation rules, per match of a correlation rule; table: match counts per rule",
    )
    h.add_argument("--output", "-o", help="write JSONL matches to this file instead of stdout")
    h.add_argument("--mode", choices=["batch", "per-rule"], default="batch", help="batch: many rules per table scan (default); per-rule: one query per rule")
    h.add_argument("--batch-size", type=int, default=10, help="rules per scan in batch mode (default 10)")
    h.add_argument(
        "--no-prefilter",
        action="store_true",
        help="batch mode: mix log sources in one scan and check each rule's log-source condition separately (slower; for comparison)",
    )
    h.add_argument(
        "--level",
        choices=["informational", "low", "medium", "high", "critical"],
        help="only run rules at or above this level (correlations can refer to others)",
    )
    h.add_argument("--verbose", "-v", action="store_true", help="list skipped/unsupported rules on stderr")
    h.set_defaults(func=cmd_hunt)

    v = sub.add_parser("coverage", help="report how many rules compile and execute, and why the rest do not")
    v.add_argument("--rules", "-r", action="append", required=True, help="rule file or directory (repeatable)")
    v.add_argument("--mapping", "-m", help="mapping YAML file or built-in name")
    v.add_argument("--format", "-f", choices=["text", "markdown", "json"], default="text")
    v.add_argument("--top", type=int, default=30, help="show this many failure reasons")
    v.add_argument("--no-execute", action="store_true", help="only compile; do not execute the SQL in DuckDB")
    v.add_argument("--min-percent", type=float, help="exit 1 if the OK percentage is below this")
    v.set_defaults(func=cmd_coverage)

    m = sub.add_parser("mappings", help="list built-in mappings")
    m.set_defaults(func=cmd_mappings)
    return p


def main(argv: Sequence[str] | None = None, out: TextIO | None = None) -> int:
    ns = build_parser().parse_args(argv)
    try:
        rc: int = ns.func(ns, out or sys.stdout)
        return rc
    except (SigmaDuckError, OSError) as e:
        print(f"sigmaduck: error: {e}", file=sys.stderr)
        return 2


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())
