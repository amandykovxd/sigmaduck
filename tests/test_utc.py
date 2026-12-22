"""Times with a time zone are in UTC, whatever the DuckDB version and the time zone of the
machine. DuckDB before 2.0.1 cannot give them to Python without the module pytz, which
sigmaduck does not install; CI has such a version in the job for Python 3.10."""

from __future__ import annotations

import datetime as dt
from typing import Any

import duckdb
import pytest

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
