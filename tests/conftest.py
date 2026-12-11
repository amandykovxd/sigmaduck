from __future__ import annotations

import json
import textwrap
from collections.abc import Callable, Sequence
from pathlib import Path
from typing import Any

import duckdb
import pytest

from sigmaduck import IDENTITY, Compiler, FieldMapping, load_rule_text
from sigmaduck.engine import Dataset

ROOT = Path(__file__).resolve().parent.parent
EXAMPLES = ROOT / "examples"


def rule_yaml(detection: str, logsource: str = "{}") -> str:
    """A minimal rule around a detection block (given without indentation)."""
    det = textwrap.indent(textwrap.dedent(detection).strip(), "  ")
    return f"title: test\nlogsource: {logsource}\ndetection:\n{det}\n"


def table(con: duckdb.DuckDBPyConnection, rows: Sequence[dict[str, Any]], tmp: Path, name: str = "events") -> Dataset:
    p = tmp / f"{name}.jsonl"
    p.write_text("".join(json.dumps(r) + "\n" for r in rows), encoding="utf-8")
    return Dataset([str(p)], con=con, view=name)


MatchFn = Callable[..., list[Any]]


@pytest.fixture
def match(tmp_path: Path) -> MatchFn:
    """match(detection_yaml, rows, mapping=IDENTITY, key="id") -> sorted ids of matching rows.

    Runs the rule with bound parameters and with the inlined-literal SQL, each with
    and without merging string matches into regular expressions, and asserts all four
    give the same answer.
    """

    def run(detection: str, rows: Sequence[dict[str, Any]], mapping: FieldMapping = IDENTITY, key: str = "id", logsource: str = "{}") -> list[Any]:
        con = duckdb.connect()
        ds = table(con, rows, tmp_path)
        rule = load_rule_text(rule_yaml(detection, logsource))
        answers = []
        for merge in (True, False):
            q = Compiler(mapping, schema=ds, merge_regex=merge).compile(rule).query(ds.view)
            for sql, params in ((q.text(), q.params()), (q.inline(), None)):
                cur = con.execute(sql, params)
                cols = [d[0] for d in cur.description]
                answers.append(sorted(dict(zip(cols, r, strict=True))[key] for r in cur.fetchall()))
            assert answers[-1] == answers[-2], (q.text(), q.params(), q.inline())
        assert answers[0] == answers[2], f"regex merge changed the result: {answers[0]} != {answers[2]}"
        return answers[0]

    return run
