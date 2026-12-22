"""Times with a time zone are in UTC, whatever the DuckDB version and the time zone of the
machine. DuckDB before 2.0.1 cannot give them to Python without the module pytz, which
sigmaduck does not install; CI has such a version in the job for Python 3.10."""

from __future__ import annotations

import datetime as dt
import json
import os
import subprocess
import sys
from pathlib import Path
from typing import Any

import duckdb
import pyarrow as pa
import pyarrow.parquet as pq
import pytest

from sigmaduck import Compiler, load_rule_text, load_rules_text
from sigmaduck.cli import _json_default, main
from sigmaduck.engine import AggregateMatch, CorrelationMatch, Dataset, Match, hunt
from sigmaduck.mapping import parse_mapping
from sigmaduck.utc import in_utc

ZONES = ["UTC", "Asia/Almaty", "America/New_York"]
NINE = "TIMESTAMPTZ '2026-12-01 14:00:00.25+05'"
AT_NINE = dt.datetime(2026, 12, 1, 9, 0, 0, 250000, dt.timezone.utc)


def session(zone: str) -> duckdb.DuckDBPyConnection:
    con = duckdb.connect()
    con.execute(f"SET TimeZone = '{zone}'")
    return con


VALUES: list[tuple[str, Any]] = [
    (NINE, AT_NINE),
    ("CAST(NULL AS TIMESTAMPTZ)", None),
    # Python has the years 1 to 9999. For others DuckDB returns text, always in UTC
    ("TIMESTAMPTZ '0001-01-01 00:00:00+00'", dt.datetime(1, 1, 1, tzinfo=dt.timezone.utc)),
    ("TIMESTAMPTZ '9999-12-31 23:59:59.999999+00'", dt.datetime.max.replace(tzinfo=dt.timezone.utc)),
    ("CAST('infinity' AS TIMESTAMPTZ)", dt.datetime.max.replace(tzinfo=dt.timezone.utc)),
    ("TIMESTAMPTZ '30828-09-14 02:48:05.47758+00'", "30828-09-14 02:48:05.47758+00"),  # the largest FILETIME
    ("TIMESTAMPTZ '0044-03-15 (BC) 00:00:00+00'", "0044-03-15 (BC) 00:00:00+00"),
    # structs, lists and maps
    (f"{{'at': {NINE}, 'n': 1}}", {"at": AT_NINE, "n": 1}),
    (f"{{'it''s \"a b\"': {{'at': {NINE}, 'x': [1, 2]}}}}", {'it\'s "a b"': {"at": AT_NINE, "x": [1, 2]}}),
    ('CAST(NULL AS STRUCT("at" TIMESTAMPTZ))', None),
    ("""CAST({'at': NULL} AS STRUCT("at" TIMESTAMPTZ))""", {"at": None}),
    (f"[{NINE}, NULL]", [AT_NINE, None]),
    (f"[[{NINE}], NULL, []]", [[AT_NINE], None, []]),
    ("CAST([] AS TIMESTAMPTZ[])", []),
    ("CAST(NULL AS TIMESTAMPTZ[])", None),
    (f"CAST([{NINE}, NULL] AS TIMESTAMPTZ[2])", [AT_NINE, None]),
    (f"[{{'at': {NINE}, 'n': 1}}, NULL]", [{"at": AT_NINE, "n": 1}, None]),
    (f"MAP {{'k': {NINE}, 'none': NULL}}", {"k": AT_NINE, "none": None}),
    ("CAST(MAP {} AS MAP(VARCHAR, TIMESTAMPTZ))", {}),
    ("CAST(NULL AS MAP(VARCHAR, TIMESTAMPTZ))", None),
    (f"MAP {{1: {{'at': [{NINE}]}}}}", {1: {"at": [AT_NINE]}}),
]


@pytest.mark.parametrize("zone", ZONES)
@pytest.mark.parametrize(("sql", "want"), VALUES, ids=[sql for sql, _ in VALUES])
def test_values(sql: str, want: Any, zone: str) -> None:
    con = session(zone)
    utc = in_utc("x", con.execute(f"DESCRIBE SELECT {sql} AS x").fetchall()[0][1])
    [(value,)] = con.execute(f"SELECT {utc.sql} FROM (SELECT {sql} AS x)").fetchall()
    assert repr(utc.read(value)) == repr(want)  # times in different zones can be equal, but not their repr


@pytest.mark.parametrize("ctype", ["TIMESTAMP", "TIMESTAMP[]", "TIME WITH TIME ZONE", "VARCHAR", "STRUCT(n INTEGER)"])
def test_other_types_stay_the_same(ctype: str) -> None:
    assert in_utc('"x"', ctype).sql == '"x"'
    assert in_utc('"x"', ctype).read(1) == 1


@pytest.mark.parametrize(
    "ctype",
    [
        'STRUCT("" INTEGER, ts TIMESTAMP WITH TIME ZONE)',  # names that SQL cannot refer to
        'STRUCT("a\x00b" INTEGER, ts TIMESTAMP WITH TIME ZONE)',
        "STRUCT(INTEGER, TIMESTAMP WITH TIME ZONE)",
        "UNION(n INTEGER, ts TIMESTAMP WITH TIME ZONE)",
        "MAP(STRUCT(n INTEGER), TIMESTAMP WITH TIME ZONE)",
    ],
)
def test_types_that_are_not_converted(ctype: str) -> None:
    """The query then returns the value as DuckDB does. That must not be an error."""
    assert in_utc("x", ctype).sql == "x"


@pytest.mark.parametrize("zone", ZONES)
@pytest.mark.parametrize(
    "condition",
    [
        "ts: '2026-12-01 09:00:00.25'",
        "ts|contains: ['2026-12-01 09:', 'x']",
        "ts|re: '^2026-12-01 09:00'",
        "ts|hour: 9",
        "ts|day: 1",
        "late|day: 2",
        "at|hour: 9",
        "ts|fieldref: naive",
        "log|contains: '2026-12-01 09:'",
    ],
)
def test_rules_see_them_in_utc(condition: str, zone: str) -> None:
    con = session(zone)
    con.execute(f"""CREATE TABLE events AS SELECT 1 AS a, {NINE} AS ts, TIMESTAMP '2026-12-01 09:00:00.25' AS naive,
        TIMESTAMPTZ '2026-12-02 03:00:00+00' AS late, {{'at': {NINE}}} AS log""")
    rule = f"title: Rule\ndetection:\n  s: {{{condition}}}\n  condition: s\n"
    mapping = parse_mapping({"name": "nested", "fields": {"at": ["log", "at"]}})
    q = Compiler(mapping, schema=Dataset.from_relation(con, "events")).compile(load_rule_text(rule)).query("events")
    assert con.execute(f"SELECT count(*) FROM ({q.text()})", q.params()).fetchall() == [(1,)]


# --- the output of a hunt ----------------------------------------------------------------

RULE = "title: Rule\nname: rule\ndetection:\n  s: {a: 1}\n  condition: s\n"
AGGREGATION = "title: Many\ndetection:\n  s: {a: 1}\n  timeframe: 5m\n  condition: s | count() by GROUP > 1\n"
CORRELATION = RULE + "---\ntitle: Many\ncorrelation: {type: event_count, rules: [rule], group-by: [GROUP], timespan: 5m, condition: {gte: 2}}\n"
TS = parse_mapping({"name": "ts", "timestamp": "ts", "fields": {"nested": ["log", "at"]}})
NINE_JSON = "2026-12-01T09:00:00.250000+00:00"


def parquet(tmp: Path, select: str) -> str:
    path = tmp / "events.parquet"
    duckdb.connect().execute(f"COPY ({select}) TO '{path}' (FORMAT parquet)")
    return str(path)


def jsonl(tmp: Path, event: dict[str, Any]) -> str:
    path = tmp / "events.jsonl"
    path.write_text(json.dumps(event) + "\n", encoding="utf-8")
    return str(path)


def found(ds: Dataset, rules: str = RULE) -> list[Any]:
    """What the last rule finds, as in the JSON output: events, or the group and the start
    of the window. It must be the same in all modes."""
    loaded = load_rules_text(rules)
    results = []
    for mode in ({}, {"prefilter": False}, {"mode": "per-rule"}):
        out: list[Any] = []

        def add(m: Match | AggregateMatch | CorrelationMatch, out: list[Any] = out) -> None:
            if m.rule is loaded[-1]:
                out.append(m.event if isinstance(m, Match) else [*m.group.values(), m.window_start])

        hunt(ds, loaded, TS, on_match=add, on_aggregate=add, on_correlation=add, **mode)  # type: ignore[arg-type]
        results.append(json.loads(json.dumps(out, default=_json_default)))
    assert results[0] == results[1] == results[2]
    return results[0]  # type: ignore[no-any-return]


@pytest.mark.parametrize("zone", ZONES)
def test_events_from_parquet(tmp_path: Path, zone: str) -> None:
    times = [NINE, "TIMESTAMPTZ '2026-07-01 23:30:00+00'", "NULL"]
    path = parquet(tmp_path, " UNION ALL ".join(f"SELECT 1 AS a, {t} AS ts, TIMESTAMP '2026-12-01 09:00:00' AS naive" for t in times))
    out = found(Dataset([path], con=session(zone)))
    assert [e["ts"] for e in out] == [NINE_JSON, "2026-07-01T23:30:00+00:00", None]
    assert {e["naive"] for e in out} == {"2026-12-01T09:00:00"}  # no zone in the data, so none here


@pytest.mark.parametrize("zone", ZONES)
def test_nested_columns_from_parquet(tmp_path: Path, zone: str) -> None:
    path = parquet(tmp_path, f"SELECT 1 AS a, {{'at': {NINE}, 'all': [{NINE}, NULL]}} AS log, [{NINE}] AS times, MAP {{'k': {NINE}}} AS tags")
    want = {"a": 1, "log": {"at": NINE_JSON, "all": [NINE_JSON, None]}, "times": [NINE_JSON], "tags": {"k": NINE_JSON}}
    assert found(Dataset([path], con=session(zone))) == [want]


@pytest.mark.parametrize("zone", ZONES)
@pytest.mark.parametrize("unit", ["ms", "us", "ns"])
def test_parquet_units(tmp_path: Path, unit: str, zone: str) -> None:
    """DuckDB 2 has its own type for nanoseconds with a time zone."""
    path = tmp_path / "events.parquet"
    pq.write_table(pa.table({"a": [1], "ts": pa.array([AT_NINE], pa.timestamp(unit, tz="Europe/Berlin"))}), path)
    assert found(Dataset([str(path)], con=session(zone))) == [{"a": 1, "ts": NINE_JSON}]


@pytest.mark.parametrize("zone", ZONES)
def test_events_from_jsonl(tmp_path: Path, zone: str) -> None:
    """DuckDB 2 reads ISO 8601 text with Z or an offset as a time with a time zone. DuckDB 1
    keeps it as text or converts it to UTC and drops the zone, depending on the release."""
    z = "2026-12-01T09:00:00Z"
    ds = Dataset([jsonl(tmp_path, {"a": 1, "ts": z, "log": {"at": z, "all": [z]}})], con=session(zone))
    [out] = found(ds)
    times = [out["ts"], out["log"]["at"], *out["log"]["all"]]
    if ds.column_type(("ts",)) == "TIMESTAMP WITH TIME ZONE":
        assert times == ["2026-12-01T09:00:00+00:00"] * 3
    else:
        assert all(t in (z, "2026-12-01T09:00:00") for t in times)


def test_a_name_that_sql_cannot_quote(tmp_path: Path) -> None:
    """It can come from a log file. The column stays as DuckDB returns it."""
    [out] = found(Dataset([jsonl(tmp_path, {"a": 1, "x\x00y": "text", "ts": "2026-12-01T09:00:00Z"})], con=session("Asia/Almaty")))
    assert (out["x\x00y"], out["ts"][:19]) == ("text", "2026-12-01T09:00:00")


@pytest.mark.parametrize("zone", ZONES)
def test_table_of_the_caller(zone: str) -> None:
    con = session(zone)
    con.execute(f'CREATE TEMP TABLE logs AS SELECT 1 AS a, {NINE} AS ts, {{\'at\': {NINE}}} AS log, [{NINE}] AS "it\'s ""x"')
    assert found(Dataset.from_relation(con, "logs")) == [{"a": 1, "ts": NINE_JSON, "log": {"at": NINE_JSON}, "it's \"x": [NINE_JSON]}]
    assert con.execute("SELECT current_setting('TimeZone')").fetchall() == [(zone,)]


@pytest.mark.parametrize("zone", ZONES)
@pytest.mark.parametrize("rules", [AGGREGATION, CORRELATION], ids=["aggregation", "correlation"])
@pytest.mark.parametrize(("group", "want"), [("host", "h"), ("logon", NINE_JSON), ("nested", NINE_JSON), ("log", {"at": NINE_JSON})])
def test_groups(tmp_path: Path, group: str, want: Any, rules: str, zone: str) -> None:
    """The group can be such a time. So is the event time, but windows are always in UTC
    and have no zone."""
    select = f"SELECT 1 AS a, 'h' AS host, {NINE} AS ts, {NINE} AS logon, {{'at': {NINE}}} AS log FROM range(2)"
    start = "2026-12-01T09:00:00" if rules is AGGREGATION else "2026-12-01T09:00:00.250000"
    assert found(Dataset([parquet(tmp_path, select)], con=session(zone)), rules.replace("GROUP", group)) == [[want, start]]


@pytest.mark.parametrize("zone", ZONES)
@pytest.mark.parametrize("mode", ["batch", "per-rule"])
def test_command_line(tmp_path: Path, mode: str, zone: str) -> None:
    """The whole program, on a machine with this time zone."""
    (tmp_path / "rule.yml").write_text(RULE, encoding="utf-8")
    argv = [
        sys.executable,
        "-m",
        "sigmaduck",
        "hunt",
        "-r",
        str(tmp_path / "rule.yml"),
        "-d",
        parquet(tmp_path, f"SELECT 1 AS a, {NINE} AS ts"),
        "--mode",
        mode,
    ]
    r = subprocess.run(argv, capture_output=True, text=True, env={**os.environ, "TZ": zone})
    assert r.returncode == 0, r.stderr
    assert r.stdout == f'{{"rule": {{"id": null, "title": "Rule", "level": null}}, "event": {{"a": 1, "ts": "{NINE_JSON}"}}}}\n'


def test_compiled_sql_is_for_the_data_as_it_is(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    """`compile --data` prints SQL for the user's own table, where the column has a time zone.
    Both events are on 1 December in UTC, but not in Almaty."""
    times = "unnest([TIMESTAMPTZ '2026-12-01 18:00:00+00', TIMESTAMPTZ '2026-12-01 20:00:00+00'])"
    path = parquet(tmp_path, f"SELECT 1 AS a, 'h' AS host, {times} AS ts")
    (tmp_path / "rule.yml").write_text(AGGREGATION.replace("GROUP", "host").replace("5m", "1d"), encoding="utf-8")
    assert main(["compile", str(tmp_path / "rule.yml"), "-d", path, "--timestamp", "ts"]) == 0
    sql = capsys.readouterr().out
    for zone in ZONES:
        con = session(zone)
        con.execute(f"CREATE VIEW events AS SELECT * FROM '{path}'")
        assert [(row[0], row[3]) for row in con.execute(sql).fetchall()] == [(dt.datetime(2026, 12, 1), 2)], zone
