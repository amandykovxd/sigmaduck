"""Legacy aggregations (``search | count(field) by group > N`` with optional ``timeframe``):
compiled to GROUP BY / HAVING, run in DuckDB, compared with hand-computed groups."""

from __future__ import annotations

import datetime as dt
import json
from collections.abc import Sequence
from pathlib import Path
from typing import Any

import duckdb
import pyarrow as pa
import pyarrow.parquet as pq
import pytest

from sigmaduck import IDENTITY, Compiler, FieldMapping, MappingError, load_rule_text
from sigmaduck.engine import AggregateMatch, Dataset, hunt
from sigmaduck.mapping import parse_mapping

from .conftest import rule_yaml

T = dt.datetime
UTC_TS = parse_mapping({"name": "ts", "timestamp": "ts"})  # identity mapping with a timestamp column

# Failed logons. Times are UTC; 5-minute windows start at 09:00 and 09:05.
LOGONS = [
    {"id": 1, "EventID": 4625, "IpAddress": "10.0.0.1", "TargetUserName": "alice", "ts": "2026-12-01 09:00:00"},
    {"id": 2, "EventID": 4625, "IpAddress": "10.0.0.1", "TargetUserName": "bob", "ts": "2026-12-01 09:01:00"},
    {"id": 3, "EventID": 4625, "IpAddress": "10.0.0.1", "TargetUserName": "carol", "ts": "2026-12-01 09:02:00"},
    {"id": 4, "EventID": 4625, "IpAddress": "10.0.0.1", "TargetUserName": "alice", "ts": "2026-12-01 09:03:00"},  # repeated user
    {"id": 5, "EventID": 4625, "IpAddress": "10.0.0.2", "TargetUserName": "dave", "ts": "2026-12-01 09:00:30"},
    {"id": 6, "EventID": 4625, "IpAddress": "10.0.0.2", "TargetUserName": "erin", "ts": "2026-12-01 09:04:59.999999"},  # last instant of 09:00
    {"id": 7, "EventID": 4625, "IpAddress": "10.0.0.2", "TargetUserName": "frank", "ts": "2026-12-01 09:05:00"},  # first instant of 09:05
    {"id": 8, "EventID": 4625, "IpAddress": None, "TargetUserName": "gina", "ts": "2026-12-01 09:00:00"},  # no group value
    {"id": 9, "EventID": 4624, "IpAddress": "10.0.0.1", "TargetUserName": "harry", "ts": "2026-12-01 09:00:00"},  # not selected
    {"id": 10, "EventID": 4625, "IpAddress": "10.0.0.1", "TargetUserName": None, "ts": "2026-12-01 09:00:10"},  # an event, no value
    {"id": 11, "EventID": 4625, "IpAddress": "10.0.0.3", "TargetUserName": "ivan", "ts": None},  # no time
    {"id": 12, "EventID": 4625, "IpAddress": "10.0.0.3", "TargetUserName": "IVAN", "ts": "2026-12-01 09:07:00"},  # values are case-sensitive
]
SEL = "selection:\n  EventID: 4625\n"


def _write(tmp: Path, rows: Sequence[dict[str, Any]], fmt: str) -> Path:
    if fmt == "parquet":
        p = tmp / "events.parquet"
        pq.write_table(rows if isinstance(rows, pa.Table) else pa.Table.from_pylist(list(rows)), p)
    else:
        p = tmp / "events.jsonl"
        p.write_text("".join(json.dumps(r) + "\n" for r in rows), encoding="utf-8")
    return p


def agg(
    tmp: Path,
    rows: Any,
    detection: str,
    mapping: FieldMapping = IDENTITY,
    logsource: str = "{}",
    fmt: str = "jsonl",
    timezone: str | None = None,
) -> list[tuple[Any, ...]]:
    """Run an aggregation rule; return ``(window_start, group value, value, event_count)``
    per reported group, None where the rule has no window / group-by.

    The query runs with bound parameters and as inlined SQL, and through ``hunt`` in
    batch mode with and without log-source pre-filtering and in per-rule mode; all
    must agree. ``timezone`` sets the session time zone, which must not matter."""
    path = _write(tmp, rows, fmt)
    con = duckdb.connect()
    if timezone:
        con.execute(f"SET TimeZone = '{timezone}'")
    ds = Dataset([str(path)], con=con)
    rule = load_rule_text(rule_yaml(detection, logsource))
    compiled = Compiler(mapping, schema=ds).compile(rule)
    a = compiled.aggregation
    assert a is not None
    q = compiled.query(ds.view)
    got = con.execute(q.text(), q.params()).fetchall()
    assert con.execute(q.inline()).fetchall() == got, q.inline()
    out = []
    for row in got:
        start, end, group, value, count = a.unpack(row)
        if a.timeframe is None:
            assert start is None and end is None
        else:
            assert end - start == dt.timedelta(seconds=a.timeframe)
        assert len(group) == (a.spec.group_by is not None)
        out.append((start, next(iter(group.values()), None), value, count))
    for kw in ({"prefilter": True}, {"prefilter": False}, {"mode": "per-rule"}):
        found: list[AggregateMatch] = []
        res = hunt(ds, [rule], mapping, on_aggregate=found.append, **kw)  # type: ignore[arg-type]
        assert [(m.window_start, next(iter(m.group.values()), None), m.value, m.event_count) for m in found] == out, kw
        assert res.statuses[0].matches == len(out)
        assert all(m.condition == a.spec.text for m in found)
    return out


# --- count(field): distinct values per group -------------------------------------------


def test_count_distinct_values_by_group(tmp_path: Path) -> None:
    # 10.0.0.1: alice, bob, carol (alice twice; event 10 has no user) = 3 values in 5 events.
    # 10.0.0.2: dave, erin, frank = 3 in 3. 10.0.0.3: ivan, IVAN = 2 in 2. Event 8 has no IP.
    assert agg(tmp_path, LOGONS, SEL + "condition: selection | count(TargetUserName) by IpAddress > 2") == [
        (None, "10.0.0.1", 3, 5),
        (None, "10.0.0.2", 3, 3),
    ]


@pytest.mark.parametrize(
    ("cmp", "expected"),
    [
        ("> 2", ["10.0.0.1", "10.0.0.2"]),
        ("> 3", []),
        (">= 3", ["10.0.0.1", "10.0.0.2"]),
        (">= 2", ["10.0.0.1", "10.0.0.2", "10.0.0.3"]),
        ("< 3", ["10.0.0.3"]),
        ("<= 2", ["10.0.0.3"]),
        ("< 2", []),
        ("= 2", ["10.0.0.3"]),
        ("== 3", ["10.0.0.1", "10.0.0.2"]),
        (">2", ["10.0.0.1", "10.0.0.2"]),
    ],
)
def test_comparison_operators(tmp_path: Path, cmp: str, expected: list[str]) -> None:
    got = agg(tmp_path, LOGONS, SEL + f"condition: selection | count(TargetUserName) by IpAddress {cmp}")
    assert [g for _, g, _, _ in got] == expected


def test_count_events_by_group(tmp_path: Path) -> None:
    assert agg(tmp_path, LOGONS, SEL + "condition: selection | count() by IpAddress >= 3") == [
        (None, "10.0.0.1", 5, 5),
        (None, "10.0.0.2", 3, 3),
    ]


def test_search_expression_filters_before_grouping(tmp_path: Path) -> None:
    det = SEL + "filter:\n  TargetUserName: alice\ncondition: selection and not filter | count() by IpAddress >= 3"
    # without alice, 10.0.0.1 keeps events 2, 3 and 10 (no user: "not filter" holds)
    assert agg(tmp_path, LOGONS, det) == [(None, "10.0.0.1", 3, 3), (None, "10.0.0.2", 3, 3)]


def test_count_without_group_is_one_global_group(tmp_path: Path) -> None:
    # 11 events with EventID 4625, including the one without an IP and the one without a time
    assert agg(tmp_path, LOGONS, SEL + "condition: selection | count() > 10") == [(None, None, 11, 11)]
    assert agg(tmp_path, LOGONS, SEL + "condition: selection | count() > 11") == []
    assert agg(tmp_path, LOGONS, SEL + "condition: selection | count(TargetUserName) = 9") == [(None, None, 9, 11)]


def test_no_events_no_group_even_for_less_than(tmp_path: Path) -> None:
    det = "selection:\n  EventID: 1\ncondition: selection | count() < 5"
    assert agg(tmp_path, LOGONS, det) == []
    assert agg(tmp_path, LOGONS, det.replace("count()", "count() by IpAddress")) == []


# --- sum / min / max / avg -------------------------------------------------------------

BYTES = [
    {"id": 1, "host": "a", "bytes": 100, "bytes_text": "100"},
    {"id": 2, "host": "a", "bytes": 250, "bytes_text": "250.5"},
    {"id": 3, "host": "b", "bytes": 5, "bytes_text": "abc"},
    {"id": 4, "host": "b", "bytes": None, "bytes_text": None},
    {"id": 5, "host": "c", "bytes": 0, "bytes_text": "-3"},
]
ALL = "s:\n  id|gte: 1\n"


@pytest.mark.parametrize(
    ("expr", "expected"),
    [
        ("sum(bytes) by host > 300", [(None, "a", 350.0, 2)]),
        ("sum(bytes_text) by host > 0", [(None, "a", 350.5, 2)]),  # b: 'abc' is not a number, sum is NULL
        ("min(bytes) by host < 10", [(None, "b", 5.0, 2), (None, "c", 0.0, 1)]),  # NULL is ignored
        ("max(bytes) by host >= 250", [(None, "a", 250.0, 2)]),
        ("avg(bytes) by host = 175", [(None, "a", 175.0, 2)]),
        ("avg(bytes_text) by host < 0", [(None, "c", -3.0, 1)]),
        ("sum(bytes) > 354.5", [(None, None, 355.0, 5)]),
        ("sum(bytes) > 355", []),
    ],
)
def test_numeric_aggregates(tmp_path: Path, expr: str, expected: list[tuple[Any, ...]]) -> None:
    assert agg(tmp_path, BYTES, ALL + f"condition: s | {expr}") == expected


# --- timeframe: fixed windows -----------------------------------------------------------


def test_timeframe_windows_split_at_boundary(tmp_path: Path) -> None:
    # 10.0.0.2 has three users, but erin (09:04:59.999999) falls in the 09:00 window and
    # frank (09:05:00) in the 09:05 one, so no 5-minute window has more than 2.
    det = SEL + "timeframe: 5m\ncondition: selection | count(TargetUserName) by IpAddress > 2"
    assert agg(tmp_path, LOGONS, det, UTC_TS) == [(T(2026, 12, 1, 9, 0), "10.0.0.1", 3, 5)]
    # every window with at least one value; event 11 (no time) is not counted
    assert agg(tmp_path, LOGONS, det.replace("> 2", ">= 1"), UTC_TS) == [
        (T(2026, 12, 1, 9, 0), "10.0.0.1", 3, 5),
        (T(2026, 12, 1, 9, 0), "10.0.0.2", 2, 2),
        (T(2026, 12, 1, 9, 5), "10.0.0.2", 1, 1),
        (T(2026, 12, 1, 9, 5), "10.0.0.3", 1, 1),
    ]


def test_wider_timeframe_joins_the_windows(tmp_path: Path) -> None:
    det = SEL + "timeframe: 10m\ncondition: selection | count(TargetUserName) by IpAddress > 2"
    assert agg(tmp_path, LOGONS, det, UTC_TS) == [(T(2026, 12, 1, 9, 0), "10.0.0.1", 3, 5), (T(2026, 12, 1, 9, 0), "10.0.0.2", 3, 3)]
    det = SEL + "timeframe: 600s\ncondition: selection | count(TargetUserName) by IpAddress > 2"  # same length, in seconds
    assert len(agg(tmp_path, LOGONS, det, UTC_TS)) == 2


def test_timeframe_less_than(tmp_path: Path) -> None:
    det = SEL + "timeframe: 5m\ncondition: selection | count() by IpAddress < 2"
    assert agg(tmp_path, LOGONS, det, UTC_TS) == [(T(2026, 12, 1, 9, 5), "10.0.0.2", 1, 1), (T(2026, 12, 1, 9, 5), "10.0.0.3", 1, 1)]


def test_timeframe_without_group(tmp_path: Path) -> None:
    # 09:00 window: events 1-6, 8 and 10 (8 has no IP, which only matters with "by");
    # 09:05 window: events 7 and 12; event 11 has no time.
    det = SEL + "timeframe: 5m\ncondition: selection | count() > 4"
    assert agg(tmp_path, LOGONS, det, UTC_TS) == [(T(2026, 12, 1, 9, 0), None, 8, 8)]
    assert agg(tmp_path, LOGONS, det.replace("> 4", "<= 2"), UTC_TS) == [(T(2026, 12, 1, 9, 5), None, 2, 2)]


def test_day_windows_start_at_midnight_utc(tmp_path: Path) -> None:
    rows = [
        {"id": 1, "host": "h", "ts": "2026-12-01 00:00:00"},
        {"id": 2, "host": "h", "ts": "2026-12-01 23:59:59"},
        {"id": 3, "host": "h", "ts": "2026-12-02 00:00:00"},
    ]
    det = ALL + "timeframe: 1d\ncondition: s | count() by host >= 1"
    assert agg(tmp_path, rows, det, UTC_TS, timezone="America/New_York") == [(T(2026, 12, 1), "h", 2, 2), (T(2026, 12, 2), "h", 1, 1)]


def test_week_windows_count_from_the_epoch(tmp_path: Path) -> None:
    # 1970-01-01 was a Thursday, and 2026-11-26 is 2969 weeks later.
    rows = [
        {"id": 1, "host": "h", "ts": "2026-11-26 00:00:00"},
        {"id": 2, "host": "h", "ts": "2026-12-01 12:00:00"},
        {"id": 3, "host": "h", "ts": "2026-12-03 00:00:00"},
    ]
    det = ALL + "timeframe: 7d\ncondition: s | count() by host >= 1"
    assert agg(tmp_path, rows, det, UTC_TS) == [(T(2026, 11, 26), "h", 2, 2), (T(2026, 12, 3), "h", 1, 1)]


# The same three instants as text with an offset, Z and no zone: 08:02Z, 08:03Z, 08:06 (UTC).
TIMES = ["2026-12-01T08:02:00Z", "2026-12-01T10:03:00+02:00", "2026-12-01 08:06:00"]
FIVE_MIN = [(T(2026, 12, 1, 8, 0), "x", 2, 2), (T(2026, 12, 1, 8, 5), "x", 1, 1)]
DET_5M = ALL + "timeframe: 5m\ncondition: s | count() by host >= 1"


@pytest.mark.parametrize("tz", ["UTC", "Pacific/Chatham", "America/Los_Angeles"])
def test_text_timestamps_with_offsets_are_converted_to_utc(tmp_path: Path, tz: str) -> None:
    # "not a time" makes read_json keep the column as VARCHAR; that row has no time.
    rows = [{"id": i + 1, "host": "x", "ts": t} for i, t in enumerate([*TIMES, "not a time"])]
    assert agg(tmp_path, rows, DET_5M, UTC_TS, timezone=tz) == FIVE_MIN
    # -00:30: 07:59:30 local is 08:29:30 UTC
    rows.append({"id": 9, "host": "x", "ts": "2026-12-01T07:59:30-00:30"})
    assert agg(tmp_path, rows, DET_5M, UTC_TS, timezone=tz) == [*FIVE_MIN, (T(2026, 12, 1, 8, 25), "x", 1, 1)]


@pytest.mark.parametrize("tz", ["UTC", "Pacific/Chatham"])
def test_timestamptz_column_from_json(tmp_path: Path, tz: str) -> None:
    rows = [{"id": i + 1, "host": "x", "ts": t} for i, t in enumerate([TIMES[0], TIMES[1], "2026-12-01T08:06:00Z"])]
    assert agg(tmp_path, rows, DET_5M, UTC_TS, timezone=tz) == FIVE_MIN


@pytest.mark.parametrize("unit", ["s", "ms", "us", "ns"])
def test_parquet_timestamp_units(tmp_path: Path, unit: str) -> None:
    times = [T(2026, 12, 1, 8, 2), T(2026, 12, 1, 8, 3), T(2026, 12, 1, 8, 6)]
    table = pa.table({"id": [1, 2, 3], "host": ["x"] * 3, "ts": pa.array(times, pa.timestamp(unit))})
    assert agg(tmp_path, table, DET_5M, UTC_TS, fmt="parquet") == FIVE_MIN


def test_parquet_timestamp_with_time_zone(tmp_path: Path) -> None:
    berlin = dt.timezone(dt.timedelta(hours=1))
    times = [T(2026, 12, 1, 9, 2, tzinfo=berlin), T(2026, 12, 1, 8, 3, tzinfo=dt.timezone.utc), T(2026, 12, 1, 9, 6, tzinfo=berlin)]
    table = pa.table({"id": [1, 2, 3], "host": ["x"] * 3, "ts": pa.array(times, pa.timestamp("us", tz="Europe/Berlin"))})
    assert agg(tmp_path, table, DET_5M, UTC_TS, fmt="parquet", timezone="Asia/Tokyo") == FIVE_MIN


def test_date_column(tmp_path: Path) -> None:
    rows = [{"id": 1, "host": "x", "ts": "2026-12-01"}, {"id": 2, "host": "x", "ts": "2026-12-01"}, {"id": 3, "host": "x", "ts": "2026-12-02"}]
    det = ALL + "timeframe: 1d\ncondition: s | count() by host >= 1"
    assert agg(tmp_path, rows, det, UTC_TS) == [(T(2026, 12, 1), "x", 2, 2), (T(2026, 12, 2), "x", 1, 1)]


@pytest.mark.parametrize("timeframe", ["5m", "7d", "365250d"])
@pytest.mark.parametrize("ctype", ["TIMESTAMP", "TIMESTAMP_MS", "VARCHAR", "DATE"])
def test_only_times_in_the_years_1_to_9999_count(ctype: str, timeframe: str) -> None:
    """DuckDB cannot calculate the window of times close to the ends of its range, and an
    error would end the hunt. A DATE can even be outside the range of TIMESTAMP."""
    first, last = "0001-01-01", "9999-12-31"
    others = ["0001-12-31 (BC)", "10000-01-01", "290309-12-22 (BC)", "294247-01-10", "infinity", "-infinity"]
    if ctype == "DATE":
        others += ["5877642-06-25 (BC)", "5881580-07-10"]
    con = duckdb.connect()
    con.execute(f"CREATE TABLE events AS SELECT CAST(t AS {ctype}) AS ts, 1 AS id FROM (SELECT unnest(?) AS t)", [[first, last, *others]])
    found: list[AggregateMatch] = []
    rule = load_rule_text(rule_yaml(ALL + f"timeframe: {timeframe}\ncondition: s | count() > 0"))
    hunt(Dataset.from_relation(con, "events"), [rule], UTC_TS, on_aggregate=found.append)
    assert [m.event_count for m in found] == [1, 1]
    if timeframe == "5m":
        assert [m.window_start for m in found] == [T(1, 1, 1), T(9999, 12, 31)]


# --- field mapping: several log sources -------------------------------------------------

MULTI = parse_mapping(
    {
        "name": "multi",
        "logsources": [
            {"name": "sysmon", "category": "proc", "conditions": {"Channel": "Sysmon"}},
            {
                "name": "security",
                "category": "proc",
                "conditions": {"Channel": "Security"},
                "fields": {"ParentImage": "ParentProcessName", "Image": "NewProcessName"},
            },
        ],
    }
)
PROCS = [
    {"id": 1, "Channel": "Sysmon", "ParentImage": "p.exe", "Image": "a.exe"},
    {"id": 2, "Channel": "Sysmon", "ParentImage": "p.exe", "Image": "b.exe"},
    {"id": 3, "Channel": "Security", "ParentProcessName": "p.exe", "NewProcessName": "c.exe"},
    {"id": 4, "Channel": "Security", "ParentProcessName": "q.exe", "NewProcessName": "a.exe"},
    {"id": 5, "Channel": "Other", "ParentImage": "p.exe", "Image": "d.exe"},  # no log source
    {"id": 6, "Channel": "Security", "ParentProcessName": "p.exe", "NewProcessName": "a.exe"},  # same image as event 1
]


def test_group_and_field_are_mapped_per_log_source(tmp_path: Path) -> None:
    det = "sel:\n  Image|endswith: '.exe'\ncondition: sel | count(Image) by ParentImage > 2"
    # p.exe: a, b (Sysmon), c, a (Security) = 3 distinct images in 4 events
    assert agg(tmp_path, PROCS, det, MULTI, logsource="{category: proc}") == [(None, "p.exe", 3, 4)]
    assert agg(tmp_path, PROCS, det.replace("> 2", ">= 1"), MULTI, logsource="{category: proc}") == [(None, "p.exe", 3, 4), (None, "q.exe", 1, 1)]


def test_event_matching_two_log_sources_counts_once_with_first_mapping(tmp_path: Path) -> None:
    mapping = parse_mapping(
        {
            "name": "overlap",
            "logsources": [
                {"name": "a", "category": "c", "conditions": {"Channel": "A"}, "fields": {"Host": "HostA"}},
                {"name": "b", "category": "c", "conditions": {"EventID": 1}, "fields": {"Host": "HostB"}},
            ],
        }
    )
    rows = [
        {"id": 1, "Channel": "A", "EventID": 1, "HostA": "x", "HostB": "y"},  # both entries: once, as x
        {"id": 2, "Channel": "A", "EventID": 2, "HostA": "x", "HostB": "z"},  # entry a: x
        {"id": 3, "Channel": "B", "EventID": 1, "HostA": "w", "HostB": "y"},  # entry b: y
    ]
    det = ALL.replace("s:", "sel:") + "condition: sel | count() by Host >= 1"
    assert agg(tmp_path, rows, det, mapping, logsource="{category: c}") == [(None, "x", 2, 2), (None, "y", 1, 1)]


def test_group_column_types_that_differ_between_sources_compare_as_text(tmp_path: Path) -> None:
    mapping = parse_mapping(
        {
            "name": "types",
            "logsources": [
                {"name": "a", "category": "c", "conditions": {"Channel": "A"}, "fields": {"Port": "PortNumber"}},
                {"name": "b", "category": "c", "conditions": {"Channel": "B"}, "fields": {"Port": "PortText"}},
            ],
        }
    )
    rows = [
        {"id": 1, "Channel": "A", "PortNumber": 445, "PortText": None},
        {"id": 2, "Channel": "B", "PortNumber": None, "PortText": "445"},
        {"id": 3, "Channel": "B", "PortNumber": None, "PortText": "80"},
    ]
    det = ALL.replace("s:", "sel:") + "condition: sel | count() by Port >= 1"
    assert agg(tmp_path, rows, det, mapping, logsource="{category: c}") == [(None, "445", 2, 2), (None, "80", 1, 1)]


def test_struct_paths_for_group_and_timestamp(tmp_path: Path) -> None:
    mapping = parse_mapping({"name": "nested", "timestamp": ["event", "created"], "fields": {"Host": ["host", "name"]}})
    rows = [{"id": i + 1, "host": {"name": "x"}, "event": {"created": t}} for i, t in enumerate([TIMES[0], TIMES[1], "2026-12-01T08:06:00Z"])]
    assert agg(tmp_path, rows, ALL + "timeframe: 5m\ncondition: s | count() by Host >= 1", mapping) == FIVE_MIN


def test_values_keep_their_type(tmp_path: Path) -> None:
    rows = [{"id": 1, "port": 445}, {"id": 2, "port": 445}, {"id": 3, "port": 80}]
    assert agg(tmp_path, rows, ALL + "condition: s | count() by port > 1") == [(None, 445, 2, 2)]


def test_json_typed_group_column_is_unwrapped(tmp_path: Path) -> None:
    # Mixed value kinds make read_json type the column JSON; the string "a" groups as a.
    rows = [{"id": 1, "host": "a"}, {"id": 2, "host": "a"}, {"id": 3, "host": {"name": "b"}}]
    con = duckdb.connect()
    ds = Dataset([str(_write(tmp_path, rows, "jsonl"))], con=con)
    assert ds.column_type(("host",)) == "JSON"
    assert agg(tmp_path, rows, ALL + "condition: s | count() by host > 1") == [(None, "a", 2, 2)]


def test_hostile_field_names_are_quoted(tmp_path: Path) -> None:
    name = 'h";DROP_TABLE_events;--'  # field names in conditions cannot contain spaces
    rows = [{"id": 1, name: "x"}, {"id": 2, name: "x"}, {"id": 3, name: "y"}]
    assert agg(tmp_path, rows, ALL + f"condition: 's | count({name}) by {name} >= 1'") == [(None, "x", 1, 2), (None, "y", 1, 1)]


# --- statuses: skipped, unsupported, errors ---------------------------------------------


def _status(tmp: Path, detection: str, mapping: FieldMapping = IDENTITY, rows: Sequence[dict[str, Any]] = LOGONS) -> tuple[str, str, list[str]]:
    ds = Dataset([str(_write(tmp, rows, "jsonl"))])
    res = hunt(ds, [load_rule_text(rule_yaml(detection))], mapping)
    st = res.statuses[0]
    return st.status, st.reason, st.missing_columns


def test_missing_group_column_skips_the_rule(tmp_path: Path) -> None:
    status, _, missing = _status(tmp_path, SEL + "condition: selection | count() by NoSuchColumn > 0")
    assert (status, missing) == ("skipped", ["NoSuchColumn"])


def test_missing_timestamp_column_skips_the_rule(tmp_path: Path) -> None:
    mapping = parse_mapping({"name": "m", "timestamp": "TimeCreated"})
    status, _, missing = _status(tmp_path, SEL + "timeframe: 5m\ncondition: selection | count() by IpAddress > 0", mapping)
    assert (status, missing) == ("skipped", ["TimeCreated"])


def test_missing_aggregated_field_counts_no_values(tmp_path: Path) -> None:
    # the field is absent, so every group has 0 distinct values
    assert agg(tmp_path, LOGONS, SEL + "condition: selection | count(Nope) by IpAddress < 1") == [
        (None, "10.0.0.1", 0, 5),
        (None, "10.0.0.2", 0, 3),
        (None, "10.0.0.3", 0, 2),
    ]


def test_timeframe_needs_a_timestamp_column(tmp_path: Path) -> None:
    status, reason, _ = _status(tmp_path, SEL + "timeframe: 5m\ncondition: selection | count() by IpAddress > 0")
    assert status == "unsupported" and "timeframe-without-timestamp" in reason


def test_timestamp_column_must_hold_times(tmp_path: Path) -> None:
    rows = [{"id": 1, "EventID": 4625, "IpAddress": "a", "ts": 1764579600}]
    status, reason, _ = _status(tmp_path, SEL + "timeframe: 5m\ncondition: selection | count() by IpAddress > 0", UTC_TS, rows)
    assert status == "error" and "BIGINT" in reason
    ds = Dataset([str(_write(tmp_path, rows, "jsonl"))])
    with pytest.raises(MappingError):
        Compiler(UTC_TS, schema=ds).compile(load_rule_text(rule_yaml(SEL + "timeframe: 5m\ncondition: selection | count() > 0")))


def test_invalid_timeframe_is_an_error(tmp_path: Path) -> None:
    status, reason, _ = _status(tmp_path, SEL + "timeframe: 5 minutes\ncondition: selection | count() > 0", UTC_TS)
    assert status == "error" and "invalid timeframe" in reason


@pytest.mark.parametrize(
    ("detection", "feature"),
    [
        ("a:\n  x: 1\nb:\n  y: 2\ncondition: a | near b", "aggregation:near"),
        ("a:\n  x: 1\nb:\n  y: 2\ncondition: [a | count() > 1, b]", "aggregation-in-condition-list"),
    ],
)
def test_unsupported_aggregations(tmp_path: Path, detection: str, feature: str) -> None:
    status, reason, _ = _status(tmp_path, detection)
    assert status == "unsupported" and f"unsupported: {feature}" in reason


def test_timeframe_without_aggregation_is_ignored(tmp_path: Path) -> None:
    ds = Dataset([str(_write(tmp_path, LOGONS, "jsonl"))])
    compiled = Compiler(UTC_TS, schema=ds).compile(load_rule_text(rule_yaml(SEL + "timeframe: 5m\ncondition: selection")))
    assert compiled.aggregation is None
    assert len(ds.con.execute(compiled.query(ds.view).text(), compiled.query(ds.view).params()).fetchall()) == 11


def test_aggregation_values_are_parameters() -> None:
    rule = load_rule_text(rule_yaml("s:\n  a: x\ntimeframe: 90s\ncondition: s | count(b) by c > 31337"))
    q = Compiler(UTC_TS).compile(rule).query()
    assert "31337" not in q.text() and "90" not in q.text()
    assert q.params()[-1] == 31337 and q.params().count(90) == 2


def test_event_rules_and_aggregation_rules_in_one_hunt(tmp_path: Path) -> None:
    ds = Dataset([str(_write(tmp_path, LOGONS, "jsonl"))])
    rules = [
        load_rule_text(rule_yaml("s:\n  TargetUserName: alice\ncondition: s").replace("title: test", "title: alice")),
        load_rule_text(rule_yaml(SEL + "condition: selection | count() by IpAddress > 4").replace("title: test", "title: spray")),
    ]
    events: list[int] = []
    groups: list[AggregateMatch] = []
    for kw in ({"prefilter": True}, {"prefilter": False}, {"mode": "per-rule"}):
        events.clear()
        groups.clear()
        res = hunt(ds, rules, on_match=lambda m: events.append(m.event["id"]), on_aggregate=groups.append, **kw)  # type: ignore[arg-type]
        assert sorted(events) == [1, 4]
        assert [(g.rule.title, g.group, g.value) for g in groups] == [("spray", {"IpAddress": "10.0.0.1"}, 5)]
        assert [s.matches for s in res.statuses] == [2, 1]
        assert res.queries == 2
