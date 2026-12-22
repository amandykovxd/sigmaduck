"""What a correlation gains from evaluating all its rules in one scan (issue #11).

    python benchmarks/correlation.py --events 10000000
    python benchmarks/correlation.py --events 1000000 --format jsonl

Uses the same synthetic data as bench.py (generated if missing). A `temporal` correlation
of N process creation rules by host is run in two ways that select the same events for the
same window functions:

* one scan per rule: a UNION ALL with one SELECT per rule;
* one scan: what `hunt` does, one SELECT that evaluates every rule on the events of the
  log sources.

Each rule looks for another combination of image and command line, so no event matches
two of them. (Where that happens, only the second way can count the event once.) The last
column is the time of the window functions alone, on the selected events in a table.

These rules select few events. The last line is the opposite, an `event_count` of all
process creation events by host.
"""

from __future__ import annotations

import argparse
import time
from collections.abc import Sequence
from dataclasses import replace
from pathlib import Path
from typing import Any

import duckdb
import yaml
from bench import IMAGES, SUSPICIOUS, generate, machine

from sigmaduck import Compiler, CorrelationRule, RuleSet, load_mapping, load_rules_text
from sigmaduck.compiler import CompiledRule
from sigmaduck.correlation_sql import compile_correlation
from sigmaduck.engine import HIT_COLUMN, Dataset, prefilter_query
from sigmaduck.sql import SQL, quote_ident

HERE = Path(__file__).resolve().parent


# The suspicious command lines of the synthetic data only occur with these images
RULES = [(IMAGES[(1, 5, 9)[i % 3]], SUSPICIOUS[i % 5]) for i in range(15)]


def rule_file(n: int) -> str:
    """The first N of 15 detection rules and their correlation."""
    docs: list[dict[str, Any]] = [
        {
            "title": f"rule {i}",
            "name": f"r{i}",
            "logsource": {"product": "windows", "category": "process_creation"},
            "detection": {
                "selection": {"Image|endswith": "\\" + image.rsplit("\\", 1)[1], "CommandLine|contains": command.split(" ", 1)[1]},
                "condition": "selection",
            },
        }
        for i, (image, command) in enumerate(RULES[:n])
    ]
    top = {"type": "temporal", "rules": [f"r{i}" for i in range(n)], "group-by": ["Computer"], "timespan": "1h", "condition": {"gte": 2}}
    return yaml.safe_dump_all([*docs, {"title": "correlation", "correlation": top}])


BROAD = """\
title: Any Process
name: any_process
logsource: {product: windows, category: process_creation}
detection:
  selection: {Image: '*'}
  condition: selection
---
title: Many Processes
correlation: {type: event_count, rules: [any_process], group-by: [Computer], timespan: 5m, condition: {gte: 100}}
"""


def one_scan_per_rule(rules: Sequence[CompiledRule], table: str) -> SQL:
    selects = []
    for i, r in enumerate(rules):
        hits = ", ".join(str(j) if i == j else "NULL" for j in range(len(rules)))
        selects.append(SQL(f"SELECT [{hits}] AS {quote_ident(HIT_COLUMN)}, * FROM {quote_ident(table)} WHERE ", r.where_flat()))
    return SQL.join("\nUNION ALL\n", selects)


def everything(_: Sequence[CompiledRule], table: str) -> SQL:
    return SQL(f"SELECT * FROM {quote_ident(table)}")


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--events", type=int, default=10_000_000)
    ap.add_argument("--format", choices=["parquet", "jsonl"], default="parquet")
    ap.add_argument("--sizes", default="2,5,10,15", help="comma-separated numbers of rules, up to 15")
    ap.add_argument("--repeat", type=int, default=3, help="take the best of this many runs")
    ap.add_argument("--threads", type=int, help="DuckDB threads (default: all cores)")
    ns = ap.parse_args()

    data = HERE / "data" / f"events_{ns.events}.parquet"
    data.parent.mkdir(exist_ok=True)
    if not data.exists():
        generate(data, ns.events)
    if ns.format == "jsonl":
        parquet, data = data, data.with_suffix(".jsonl")
        if not data.exists():
            duckdb.connect().execute(f"COPY (SELECT * FROM '{parquet}') TO '{data}' (FORMAT json)")
    con = duckdb.connect()
    if ns.threads:
        con.execute(f"SET threads = {ns.threads}")
    t0 = time.perf_counter()
    ds = Dataset([str(data)], con)
    opened = time.perf_counter() - t0
    compiler = Compiler(replace(load_mapping("windows"), timestamp=("UtcTime",)), schema=ds)
    threads = ds.con.execute("SELECT current_setting('threads')").fetchall()[0][0]
    print(f"machine: {machine()}, {threads} DuckDB threads")
    print(f"{ns.events:,} events, {ns.format}, {data.stat().st_size / 2**20:,.0f} MiB, opened in {opened:.2f} s, best of {ns.repeat}")

    def run(rule_text: str) -> tuple[list[float], int, int]:
        """Best time of each way and of the window functions, number of events and matches."""
        rules = load_rules_text(rule_text)
        top = rules[-1]
        assert isinstance(top, CorrelationRule)
        compiled = compile_correlation(compiler, RuleSet(rules).resolve(top))
        selected = prefilter_query(compiled.units, ds.view)
        ds.con.execute("CREATE OR REPLACE TEMP TABLE selected AS " + selected.text(), selected.params())
        ways = [compiled.query(ds.view, one_scan_per_rule), compiled.query(ds.view, prefilter_query), compiled.query("selected", everything)]
        best = [float("inf")] * len(ways)
        answers = []
        for _ in range(ns.repeat):
            for i, q in enumerate(ways):
                t = time.perf_counter()
                answers.append(ds.con.execute(q.text(), q.params()).fetchall())
                best[i] = min(best[i], time.perf_counter() - t)
        assert all(a == answers[0] for a in answers), "the two ways found different matches"
        return best, ds.con.execute("SELECT count(*) FROM selected").fetchall()[0][0], len(answers[0])

    print("| rules | one scan per rule | one scan | events selected | matches | window functions alone |")
    print("|---:|---:|---:|---:|---:|---:|")
    for n in (int(s) for s in ns.sizes.split(",")):
        best, events, matches = run(rule_file(n))
        print(f"| {n} | {best[0]:.2f} s | {best[1]:.2f} s | {events:,} | {matches:,} | {best[2]:.2f} s |")
    best, events, matches = run(BROAD)
    print(f"event_count of {events:,} events: {best[1]:.2f} s, window functions alone {best[2]:.2f} s, {matches:,} matches")


if __name__ == "__main__":
    main()
