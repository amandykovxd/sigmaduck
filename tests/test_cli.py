from __future__ import annotations

import io
import json
from pathlib import Path

import duckdb
import pytest

from sigmaduck.cli import main

from .conftest import EXAMPLES, rule_yaml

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
    assert "GROUP BY" in out and '"TimeCreated" AS "__sigmaduck_time"' in out and 'time_bucket(to_seconds(300), "__sigmaduck_time"' in out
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
    assert len(lines) == 11
    assert {"rule", "event"} == set(lines[0])
    # one line per group for the aggregation rule, after the event matches
    assert lines[-2] == {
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
    # then the matches of the correlation rule
    assert lines[-1]["rule"]["title"] == "Password Spraying Followed By A Logon"
    assert lines[-1]["correlation"]["group"] == {"IpAddress": "10.20.4.99"}
    # one scan per log source (process_creation, network_connection, registry_set),
    # plus one query for the aggregation rule and one for the correlation rule
    assert "8 rules run in 5 queries, 11 matches" in capsys.readouterr().err


def test_hunt_no_prefilter_same_matches(capsys: pytest.CaptureFixture[str]) -> None:
    rc, out = run("hunt", "-r", str(RULES), "-d", str(DATA), "-m", "windows")
    assert rc == 0
    rc, out_np = run("hunt", "-r", str(RULES), "-d", str(DATA), "-m", "windows", "--no-prefilter")
    assert rc == 0
    assert sorted(out.splitlines()) == sorted(out_np.splitlines())
    assert "8 rules run in 3 queries, 11 matches" in capsys.readouterr().err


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


@pytest.fixture
def lookahead(tmp_path: Path) -> str:
    """A rule with a regular expression that DuckDB rejects."""
    p = tmp_path / "lookahead.yml"
    logsource = "logsource: {category: process_creation, product: windows}"
    p.write_text(f"title: Lookahead\n{logsource}\ndetection:\n  s: {{CommandLine|re: 'cmd(?!x)'}}\n  condition: s\n", encoding="utf-8")
    return str(p)


def test_compile_reports_a_regex_that_duckdb_rejects(lookahead: str, capsys: pytest.CaptureFixture[str]) -> None:
    good = str(RULES / "proc_lsass_dump_comsvcs.yml")
    for data in ([], ["-d", str(DATA)]):
        _, sql = run("compile", good, *data)
        assert run("compile", lookahead, good, *data) == (1, sql)
        assert capsys.readouterr().err.startswith(f"{lookahead}: DuckDB rejects the regular expression 'cmd(?!x)': ")


@pytest.mark.parametrize("mode", ["batch", "per-rule"])
def test_hunt_lists_rules_with_errors(lookahead: str, mode: str, capsys: pytest.CaptureFixture[str]) -> None:
    args = ("-r", str(RULES), "-d", str(DATA), "-m", "windows", "--mode", mode)
    expected = run("hunt", *args)
    capsys.readouterr()
    for verbose in ([], ["-v"]):
        assert run("hunt", "-r", lookahead, *args, *verbose) == expected
        err = capsys.readouterr().err
        assert "8 rules run in" in err and "errors 1," in err
        assert err.count(f"\n  error       {lookahead}: DuckDB rejects the regular expression 'cmd(?!x)': ") == 1


FAILED = """\
title: Failed Logon
id: 11111111-1111-4111-8111-111111111111
name: failed_logon
level: low
logsource: {product: windows, service: security}
detection:
  selection: {EventID: 4625}
  condition: selection
"""
MANY_FAILED = """\
title: Many Failed Logons
level: high
correlation:
  type: event_count
  rules: [failed_logon]
  group-by: [IpAddress, TargetUserName]
  timespan: 1m
  condition: {gte: 3}
"""


@pytest.fixture
def one_file(tmp_path: Path) -> str:
    p = tmp_path / "many_failed.yml"
    p.write_text(f"{FAILED}---\n{MANY_FAILED}", encoding="utf-8")
    return str(p)


@pytest.fixture
def two_files(tmp_path: Path) -> tuple[str, str]:
    (tmp_path / "base").mkdir()
    for path, text in (("base/failed.yml", FAILED), ("many.yml", MANY_FAILED.replace("failed_logon", "11111111-1111-4111-8111-111111111111"))):
        (tmp_path / path).write_text(text, encoding="utf-8")
    return str(tmp_path / "base"), str(tmp_path / "many.yml")


def test_compile_correlation(one_file: str) -> None:
    rc, out = run("compile", "-m", "windows", one_file)
    assert rc == 0
    assert out.splitlines()[:4] == [
        "-- Many Failed Logons",
        "-- correlation: event_count >= 3 by IpAddress, TargetUserName within 1m; one row per match",
        "-- built on: Failed Logon (11111111-1111-4111-8111-111111111111)",
        "WITH hits AS (",
    ]
    assert out.count(";\n") == 1  # only used by the correlation: no query of its own
    rc, out = run("compile", "-m", "windows", "-d", str(DATA), "--params", one_file)
    assert rc == 0 and json.loads(out.split("-- params: ", 1)[1]) == ["Security", 4625, 3, 60]


def test_compile_correlation_with_rules_in_other_files(two_files: tuple[str, str], capsys: pytest.CaptureFixture[str]) -> None:
    base, many = two_files
    expected = run("compile", "-m", "windows", many, base)
    assert expected[0] == 0 and expected[1].startswith("-- Many Failed Logons\n") and expected[1].count(";\n") == 1
    assert run("compile", "-m", "windows", many, "--library", base) == expected
    rc, out = run("compile", "-m", "windows", base, many + "x", many, "--library", many)  # a missing file does not stop the others
    assert rc == 1 and out == expected[1] and "many.ymlx' does not exist" in capsys.readouterr().err
    rc, out = run("compile", "-m", "windows", many)
    assert rc == 1 and out == ""
    assert "the rule '11111111-1111-4111-8111-111111111111' it refers to is not among the loaded rules" in capsys.readouterr().err


def test_compile_generate_prints_the_rules_too(tmp_path: Path) -> None:
    p = tmp_path / "r.yml"
    p.write_text(f"{FAILED}---\ngenerate: true\n{MANY_FAILED}", encoding="utf-8")
    rc, out = run("compile", "-m", "windows", str(p))
    assert rc == 0 and [line for line in out.splitlines() if line.startswith("-- ") and "Logon" in line][:2] == [
        "-- Failed Logon (11111111-1111-4111-8111-111111111111)",
        "-- Many Failed Logons",
    ]


@pytest.mark.parametrize("newline", ["\\n", "\\r", "\\u2028", "\\x85"])
def test_text_of_a_rule_stays_in_the_comment(tmp_path: Path, newline: str) -> None:
    evil = f'"x{newline}DROP TABLE events; --"'
    legacy = f"title: {evil}\nid: {evil}\ndetection:\n  s: {{EventID: 1}}\n  condition: 's | count(EventID) by EventID > 0'\n"
    base = f"title: {evil}\nname: b\ndetection:\n  s: {{EventID: 1}}\n  condition: s\n"
    top = f"title: {evil}\ncorrelation: {{type: event_count, rules: [b], group-by: [{evil}], timespan: 1m, condition: {{gte: 1}}}}\n"
    (tmp_path / "r.yml").write_text("---\n".join([legacy, base, top]), encoding="utf-8")
    rc, out = run("compile", "--timestamp", "ts", "-d", str(DATA), str(tmp_path / "r.yml"))
    assert rc == 0
    con = duckdb.connect()
    con.execute("CREATE TABLE events AS SELECT 1 AS EventID, TIMESTAMP '2026-12-01' AS ts")
    con.execute(out)
    assert con.execute("SELECT count(*) FROM events").fetchone() == (1,)


def test_hunt_correlation(one_file: str, capsys: pytest.CaptureFixture[str]) -> None:
    rc, out = run("hunt", "-r", one_file, "-d", str(DATA), "-m", "windows", "-v")
    assert rc == 0
    assert [json.loads(line) for line in out.splitlines()] == [
        {
            "rule": {"id": None, "title": "Many Failed Logons", "level": "high"},
            "correlation": {
                "condition": "event_count >= 3 by IpAddress, TargetUserName within 1m",
                "group": {"IpAddress": "10.20.4.17", "TargetUserName": "j.doe"},
                "window_start": "2026-12-01T08:59:10",
                "window_end": "2026-12-01T08:59:31",
                "value": 3,
                "event_count": 3,
                "events_by_rule": {"failed_logon": 3},
            },
        }
    ]
    err = capsys.readouterr().err
    assert "1 rules run in 1 queries, 1 matches" in err and "only used by correlations 1, skipped 0" in err
    assert f"base        {one_file} (document 1): only used by correlation rules" in err
    rc, out = run("hunt", "-r", one_file, "-d", str(DATA), "-m", "windows", "-f", "table")
    assert [line.split()[:2] for line in out.splitlines()] == [["matches", "level"], ["1", "high"]]


def test_hunt_library_and_level(two_files: tuple[str, str], one_file: str, capsys: pytest.CaptureFixture[str]) -> None:
    base, many = two_files
    expected = run("hunt", "-r", many, "-r", base, "-d", str(DATA), "-m", "windows")[1]
    assert expected.count("\n") == 1 and "only used by correlations 1," in capsys.readouterr().err
    assert run("hunt", "-r", many, "-l", base, "-d", str(DATA), "-m", "windows") == (0, expected)
    assert "only used" not in capsys.readouterr().err
    # the rule it refers to has a lower level, but can still be used
    assert run("hunt", "-r", many, "-r", base, "-d", str(DATA), "-m", "windows", "--level", "high") == (0, expected)
    rc, out = run("hunt", "-r", many, "-d", str(DATA), "-m", "windows")
    assert rc == 0 and out == "" and "errors 1" in capsys.readouterr().err


FOREIGN = '{"foo": 1, "bar": "x"}'
NO_COLUMN = "s: {Image: x}\ncondition: s"


@pytest.mark.parametrize(
    ("log", "detections", "options", "want"),
    [
        (FOREIGN, [NO_COLUMN], [], "Columns in the data: foo, bar"),
        (FOREIGN, ["s: {foo: 1, Image: x}\ncondition: s"], [], "Columns in the data: foo, bar"),
        # rules that can run without a column of their own
        (FOREIGN, [NO_COLUMN, "s: {Image: x}\ncondition: not s"], [], "Columns in the data: foo, bar"),
        (FOREIGN, [NO_COLUMN, "s: {Image: null}\ncondition: s"], [], "Columns in the data: foo, bar"),
        (FOREIGN, [NO_COLUMN, "s: [x]\ncondition: s"], [], "Columns in the data: foo, bar"),
        ('{"Message": 1}', [NO_COLUMN, "s: [x]\ncondition: s"], ["-m", "windows"], ""),
        (FOREIGN, [NO_COLUMN, "s: {foo: 1}\ncondition: s"], [], ""),
        (FOREIGN, [NO_COLUMN, "s: {foo: 2}\ncondition: s"], [], ""),
        (FOREIGN, ["s: [x]\ncondition: s"], [], ""),
        ("", [NO_COLUMN], [], "The data has no events"),
        ("", [NO_COLUMN, "s: {Image: x}\ncondition: not s"], [], "The data has no events"),
        ('{"winlog": {"Image2": 1}}', [NO_COLUMN], [], "Columns in the data: winlog"),
        (json.dumps({"a\x1b[31m": 1, "b\u202e": 2, "c, d": 3, "ключ": 4}), [NO_COLUMN], [], "Columns in the data: 'a\\x1b[31m', 'b\\u202e', c, d, ключ"),
        (json.dumps({"a" * 480: 1, "b" * 30: 2}), [NO_COLUMN], [], f"Columns in the data: {'a' * 480}, {'b' * 18} ..."),
    ],
)
def test_hunt_warns_if_no_rule_finds_its_columns(
    tmp_path: Path, log: str, detections: list[str], options: list[str], want: str, capsys: pytest.CaptureFixture[str]
) -> None:
    (tmp_path / "log.jsonl").write_text(log, encoding="utf-8")
    for i, detection in enumerate(detections):
        (tmp_path / f"{i}.yml").write_text(rule_yaml(detection), encoding="utf-8")
    rc, _ = run("hunt", "-r", str(tmp_path), "-d", str(tmp_path / "log.jsonl"), *options)
    assert rc == 0
    warnings = [line for line in capsys.readouterr().err.splitlines() if "warning" in line]
    assert warnings == ([f"[sigmaduck] warning: no rule found the columns it needs. {want}"] if want else [])


def test_hunt_warns_if_a_correlation_finds_no_columns(tmp_path: Path, one_file: str, capsys: pytest.CaptureFixture[str]) -> None:
    """The rule it refers to finds its columns, but does not run on its own."""
    (tmp_path / "log.jsonl").write_text('{"EventID": 4625, "Channel": "Security"}', encoding="utf-8")
    assert run("hunt", "-r", one_file, "-d", str(tmp_path / "log.jsonl"), "-m", "windows") == (0, "")
    assert "warning: no rule found the columns it needs. Columns in the data: EventID, Channel\n" in capsys.readouterr().err


def test_no_warning_for_rules_that_are_skipped_for_another_reason(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    (tmp_path / "linux.yml").write_text(rule_yaml(NO_COLUMN, "{product: linux}"), encoding="utf-8")
    assert run("hunt", "-r", str(tmp_path), "-d", str(DATA), "-m", "windows") == (0, "")
    err = capsys.readouterr().err
    assert "skipped 1" in err and "warning" not in err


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
