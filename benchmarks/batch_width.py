"""Why wide batches are slower (issue #9): time the scans with and without the hit list.

    python benchmarks/batch_width.py --events 1000000 --rules .sigmahq/rules/windows

Uses the same synthetic data as bench.py (generated if missing). For each batch size,
runs every runnable rule in pre-filtered batches (as `hunt` does) two ways, without
fetching rows into Python:

* filter only: ``SELECT count(*)`` over the batch query, so DuckDB drops the unused
  hit-list column and only evaluates the WHERE (the OR of the batch's rules);
* filter + hit list: also sums the hit lists, which needs one ``CASE WHEN`` per rule
  on every row that passed the WHERE.

Prints wall time and the process's CPU time (user + system) for each.
"""

from __future__ import annotations

import argparse
import resource
import time
from pathlib import Path

from bench import generate, machine

from sigmaduck import load_mapping
from sigmaduck.engine import HIT_COLUMN, Dataset, compile_for_dataset, load_rules, prefilter_query, source_groups
from sigmaduck.sql import SQL, quote_ident

HERE = Path(__file__).resolve().parent


def cpu_s() -> float:
    r = resource.getrusage(resource.RUSAGE_SELF)
    return r.ru_utime + r.ru_stime


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--events", type=int, default=1_000_000)
    ap.add_argument("--rules", action="append", required=True, help="rule directory (repeatable)")
    ap.add_argument("--sizes", default="1,10,100,1000", help="comma-separated batch sizes")
    ap.add_argument("--repeat", type=int, default=1, help="take the best of this many runs")
    ns = ap.parse_args()

    data = HERE / "data" / f"events_{ns.events}.parquet"
    data.parent.mkdir(exist_ok=True)
    if not data.exists():
        generate(data, ns.events)
    rules, _ = load_rules(ns.rules)
    ds = Dataset([str(data)])
    compiled, _ = compile_for_dataset(rules, ds, load_mapping("windows"))
    groups = source_groups(compiled)
    print(f"machine: {machine()}")
    print(f"{ns.events:,} events, {len(compiled)} runnable rules in {len(groups)} log-source groups")
    print("| rules per scan | scans | rows passing a scan | CASE WHEN evaluations | filter only: wall / CPU | filter + hit list: wall / CPU | hits |")
    print("|---:|---:|---:|---:|---:|---:|---:|")
    hits_col = quote_ident(HIT_COLUMN)
    for size in (int(s) for s in ns.sizes.split(",")):
        chunks = [g[i : i + size] for g in groups for i in range(0, len(g), size)]
        res: dict[bool, tuple[float, float, int, int]] = {}
        case_evals = 0
        for with_hits in (False, True):
            best: tuple[float, float, int, int] | None = None
            for _ in range(ns.repeat):
                t, c, rows, hits = time.perf_counter(), cpu_s(), 0, 0
                for chunk in chunks:
                    q = prefilter_query(chunk, ds.view)
                    agg = f"count(*), sum(list_count({hits_col}))" if with_hits else "count(*), 0"
                    w = SQL(f"SELECT {agg} FROM (", q, ")")
                    r = ds.con.execute(w.text(), w.params()).fetchone()
                    assert r is not None
                    rows += int(r[0])
                    case_evals += len(chunk) * int(r[0]) if with_hits else 0
                    hits += int(r[1] or 0)
                run = (time.perf_counter() - t, cpu_s() - c, rows, hits)
                if best is None or run[0] < best[0]:
                    best = run
            assert best is not None
            res[with_hits] = best
        case_evals //= ns.repeat
        f, h = res[False], res[True]
        assert f[2] == h[2]
        print(f"| {size} | {len(chunks)} | {f[2]:,} | {case_evals / 1e6:,.1f} M | {f[0]:.1f} s / {f[1]:.0f} s | {h[0]:.1f} s / {h[1]:.0f} s | {h[3]:,} |")


if __name__ == "__main__":
    main()
