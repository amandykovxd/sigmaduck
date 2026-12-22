from __future__ import annotations

import io
import json
from pathlib import Path

from sigmaduck.cli import main
from sigmaduck.coverage import run_coverage

FIX = Path(__file__).parent / "fixtures" / "coverage"


def test_outcomes_per_rule() -> None:
    report = run_coverage([FIX])
    by_file = {Path(o.path).name: (o.outcome, o.feature) for o in report.outcomes}
    assert by_file == {
        "ok.yml": ("ok", None),
        "keywords.yml": ("ok", None),
        # a GROUP BY query with a time window, executed with a placeholder timestamp column
        "aggregation.yml": ("ok", None),
        "near.yml": ("unsupported", "aggregation:near"),
        "expand.yml": ("unsupported", "modifier:expand"),
        "correlation.yml (document 1)": ("ok", None),
        "correlation.yml (document 2)": ("ok", None),
        "correlation.yml (document 3)": ("ok", None),
        "correlation.yml (document 4)": ("unsupported", "correlation:value_avg"),
        # the other correlations have the problem of a rule they refer to
        "correlation.yml (document 5)": ("unsupported", "aggregation:near"),
        "correlation.yml (document 6)": ("sql-error", "duckdb:regex-rejected-by-re2"),
        "correlation.yml (document 7)": ("invalid", "RuleReferenceError"),
        "correlation.yml (document 8)": ("invalid", "RuleParseError"),
        "bad_condition.yml": ("invalid", "ConditionSyntaxError"),
        # compiles fine, but DuckDB's RE2 engine has no lookahead: caught by executing the SQL
        "re2_rejects.yml": ("sql-error", "duckdb:regex-rejected-by-re2"),
    }
    assert report.total == 15
    assert round(report.percent_ok, 2) == 40.0
    assert report.correlation_rules == (7, 2)


def test_rejected_regex_detail() -> None:
    details = {o.path.rpartition("/")[2]: o.detail for o in run_coverage([FIX]).outcomes if o.outcome == "sql-error"}
    reason = "DuckDB rejects the regular expression 'foo(?=bar)': Invalid Input Error: invalid perl operator: (?="
    assert details == {"re2_rejects.yml": reason, "correlation.yml (document 6)": f"in the rule 're2_rejects' it refers to: {reason}"}


def test_no_execute_skips_duckdb_validation() -> None:
    report = run_coverage([FIX / "re2_rejects.yml"], execute=False)
    assert [o.outcome for o in report.outcomes] == ["ok"]


def test_cli_formats_and_threshold() -> None:
    out = io.StringIO()
    assert main(["coverage", "-r", str(FIX), "-f", "json"], out=out) == 0
    data = json.loads(out.getvalue())
    assert data["total"] == 15 and data["ok"] == 6
    assert data["correlation_rules"] == {"total": 7, "ok": 2}
    assert data["failures_by_feature"]["aggregation:near"] == 2
    out = io.StringIO()
    assert main(["coverage", "-r", str(FIX), "-f", "markdown"], out=out) == 0
    assert "**6 / 15 rules (40.00%) compiled and executed in DuckDB.**" in out.getvalue()
    assert "Of these, 2 / 7 correlation rules." in out.getvalue()
    out = io.StringIO()
    assert main(["coverage", "-r", str(FIX)], out=out) == 0
    assert out.getvalue().startswith("6/15 rules OK (40.00%)\n  correlation  2/7 OK\n")
    assert main(["coverage", "-r", str(FIX), "--min-percent", "50"], out=io.StringIO()) == 1


def test_no_line_about_correlation_rules_if_there_are_none() -> None:
    report = run_coverage([FIX / "ok.yml"])
    assert report.correlation_rules == (0, 0)
    assert "correlation" not in report.to_text() + report.to_text(markdown=True)
