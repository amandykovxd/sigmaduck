from __future__ import annotations

import io
import json
from pathlib import Path

import pytest

from sigmaduck.cli import main

from .conftest import EXAMPLES

RULES = EXAMPLES / "rules"
DATA = EXAMPLES / "data" / "events.jsonl"


def run(*argv: str) -> tuple[int, str]:
    out = io.StringIO()
    rc = main(list(argv), out=out)
    return rc, out.getvalue()


def test_compile_inline_and_params() -> None:
    rc, out = run("compile", str(RULES / "proc_lsass_dump_comsvcs.yml"))
    assert rc == 0
    assert out.startswith("-- LSASS Memory Dump Via Comsvcs MiniDump (")
    assert "ILIKE '%comsvcs%' ESCAPE" in out
    rc, out = run("compile", "--params", str(RULES / "proc_lsass_dump_comsvcs.yml"))
    assert "ILIKE ? ESCAPE" in out
    params = json.loads(out.split("-- params: ", 1)[1])
    assert "%comsvcs%" in params


def test_compile_with_mapping_and_data_schema() -> None:
    rc, out = run("compile", "-m", "windows", "-d", str(DATA), str(RULES / "sec_4688_certutil_download.yml"), "--table", "logs")
    assert rc == 0
    assert 'FROM "logs"' in out
    assert '"NewProcessName"' in out
    # EventID is a BIGINT in the data, so it is compared as a number
    assert '"EventID" = 4688' in out


def test_compile_reports_missing_columns(tmp_path: Path) -> None:
    rule = tmp_path / "r.yml"
    rule.write_text("title: r\nlogsource: {}\ndetection:\n  s:\n    Nope: x\n    Image: y\n  condition: s\n", encoding="utf-8")
    rc, out = run("compile", "-d", str(DATA), str(rule))
    assert rc == 0
    assert "columns not in data (treated as no match): Nope" in out


def test_compile_aggregation_rule(tmp_path: Path) -> None:
    rule = RULES / "sec_failed_logons_many_accounts_one_source.yml"
    rc, out = run("compile", "-m", "windows", "-d", str(DATA), str(rule))
    assert rc == 0
    assert "-- aggregation: count(TargetUserName) by IpAddress > 3, in fixed 5m windows from 1970-01-01 00:00 UTC; one row per group" in out
    assert "GROUP BY" in out and 'time_bucket(to_seconds(300), "TimeCreated"' in out
    assert "HAVING count(DISTINCT" in out and out.rstrip().endswith(";")
    rc, out = run("compile", "--params", "-m", "windows", "--timestamp", "EventTime", str(rule))
    assert rc == 0
    assert '"EventTime"' in out and '"TimeCreated"' not in out
    assert json.loads(out.split("-- params: ", 1)[1])[-1] == 3


def test_hunt_timestamp_option(capsys: pytest.CaptureFixture[str]) -> None:
    rule = str(RULES / "sec_failed_logons_many_accounts_one_source.yml")
    # without a mapping there is no timestamp column, so the timeframe cannot be used
    rc, out = run("hunt", "-r", rule, "-d", str(DATA), "-v")
    assert rc == 0 and out == ""
    err = capsys.readouterr().err
    assert "unsupported 1" in err and "timeframe-without-timestamp" in err
    rc, out = run("hunt", "-r", rule, "-d", str(DATA), "--timestamp", "TimeCreated")
    assert rc == 0
    assert [json.loads(line)["aggregation"]["group"] for line in out.splitlines()] == [{"IpAddress": "10.20.4.99"}]


def test_compile_error_exit_code(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    bad = tmp_path / "bad.yml"
    bad.write_text("title: x\n", encoding="utf-8")
    rc, _ = run("compile", str(bad), str(RULES / "proc_lsass_dump_comsvcs.yml"))
    assert rc == 1
    assert "missing or invalid detection" in capsys.readouterr().err


def test_hunt_jsonl(capsys: pytest.CaptureFixture[str]) -> None:
    rc, out = run("hunt", "-r", str(RULES), "-d", str(DATA), "-m", "windows")
    assert rc == 0
    lines = [json.loads(line) for line in out.splitlines()]
    assert len(lines) == 10
    assert {"rule", "event"} == set(lines[0])
    # one line per group for the aggregation rule, after the event matches
    assert lines[-1] == {
        "rule": {"id": "6f3f1c1e-7d0a-4c55-9b1e-1a2b3c4d5e07", "title": "Failed Logons For Many Accounts From One Source", "level": "medium"},
        "aggregation": {
            "condition": "count(TargetUserName) by IpAddress > 3",
            "group": {"IpAddress": "10.20.4.99"},
            "window_start": "2026-12-01T09:40:00",
            "window_end": "2026-12-01T09:45:00",
            "value": 4,
            "event_count": 5,
        },
    }
    # one scan per log source (process_creation, network_connection, registry_set),
    # plus one query for the aggregation rule
    assert "7 rules run in 4 queries, 10 matches" in capsys.readouterr().err


def test_hunt_no_prefilter_same_matches(capsys: pytest.CaptureFixture[str]) -> None:
    rc, out = run("hunt", "-r", str(RULES), "-d", str(DATA), "-m", "windows")
    assert rc == 0
    rc, out_np = run("hunt", "-r", str(RULES), "-d", str(DATA), "-m", "windows", "--no-prefilter")
    assert rc == 0
    assert sorted(out.splitlines()) == sorted(out_np.splitlines())
    assert "7 rules run in 2 queries, 10 matches" in capsys.readouterr().err


def test_hunt_table_output_file_and_level(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    out_file = tmp_path / "m.jsonl"
    rc, out = run("hunt", "-r", str(RULES), "-d", str(DATA), "-m", "windows", "-f", "table", "--level", "critical", "-o", str(out_file))
    assert rc == 0
    assert out.splitlines()[0].split() == ["matches", "level", "rule", "id"]
    assert "LSASS Memory Dump Via Comsvcs MiniDump" in out
    assert len(out.splitlines()) == 2
    assert out_file.read_text(encoding="utf-8") == ""  # table format writes no JSONL


def test_hunt_verbose_lists_skipped(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    (tmp_path / "linux.yml").write_text("title: l\nlogsource: {product: linux}\ndetection:\n  s: {a: 1}\n  condition: s\n", encoding="utf-8")
    (tmp_path / "broken.yml").write_text("nope: [", encoding="utf-8")
    rc, _ = run("hunt", "-r", str(tmp_path), "-d", str(DATA), "-m", "windows", "-f", "none", "-v")
    err = capsys.readouterr().err
    assert rc == 0
    assert "skipped" in err and "no mapping for log source product=linux" in err
    assert "load-fail" in err


def test_hunt_bad_data_is_error_exit_2(capsys: pytest.CaptureFixture[str]) -> None:
    rc, _ = run("hunt", "-r", str(RULES), "-d", "data.csv")
    assert rc == 2
    assert "cannot infer format" in capsys.readouterr().err


def test_mappings_list() -> None:
    rc, out = run("mappings")
    assert rc == 0
    assert out.startswith("windows: ")


def test_module_entry_point() -> None:
    import subprocess
    import sys

    r = subprocess.run([sys.executable, "-m", "sigmaduck", "--version"], capture_output=True, text=True, check=True)
    assert r.stdout.strip().startswith("sigmaduck ")
