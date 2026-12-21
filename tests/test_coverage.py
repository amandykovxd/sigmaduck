from __future__ import annotations

import io
import json
from pathlib import Path

from sigmaduck.cli import main
from sigmaduck.coverage import run_coverage

FIX = Path(__file__).parent / "fixtures" / "coverage"


def test_outcomes_per_file() -> None:
    report = run_coverage([FIX])
    by_file = {Path(o.path).name: (o.outcome, o.feature) for o in report.outcomes}
    assert by_file == {
        "ok.yml": ("ok", None),
        "keywords.yml": ("ok", None),
        # a GROUP BY query with a time window, executed with a placeholder timestamp column
        "aggregation.yml": ("ok", None),
        "near.yml": ("unsupported", "aggregation:near"),
        "expand.yml": ("unsupported", "modifier:expand"),
        "correlation.yml": ("unsupported", "correlation-rule"),
        "bad_condition.yml": ("invalid", "ConditionSyntaxError"),
        # compiles fine, but DuckDB's RE2 engine has no lookahead: caught by executing the SQL
        "re2_rejects.yml": ("sql-error", "duckdb:regex-rejected-by-re2"),
    }
    assert report.total == 8
    assert round(report.percent_ok, 2) == 37.5


def test_no_execute_skips_duckdb_validation() -> None:
    report = run_coverage([FIX / "re2_rejects.yml"], execute=False)
    assert [o.outcome for o in report.outcomes] == ["ok"]


def test_cli_formats_and_threshold() -> None:
    out = io.StringIO()
    assert main(["coverage", "-r", str(FIX), "-f", "json"], out=out) == 0
    data = json.loads(out.getvalue())
    assert data["total"] == 8 and data["ok"] == 3
    assert data["failures_by_feature"]["aggregation:near"] == 1
    out = io.StringIO()
    assert main(["coverage", "-r", str(FIX), "-f", "markdown"], out=out) == 0
    assert "**3 / 8 rules (37.50%) compiled and executed in DuckDB.**" in out.getvalue()
    out = io.StringIO()
    assert main(["coverage", "-r", str(FIX)], out=out) == 0
    assert out.getvalue().startswith("3/8 rules OK (37.50%)")
    assert main(["coverage", "-r", str(FIX), "--min-percent", "50"], out=io.StringIO()) == 1
