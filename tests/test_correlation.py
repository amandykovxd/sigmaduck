"""Correlation rules run over a few events, with the matches worked out by hand: what
happens at the edges of a window, with equal and missing times, NULL group keys, and so
on. The definitions are in the README; test_correlation_reference.py checks them on random
rules and events."""

from __future__ import annotations

import datetime as dt
from collections.abc import Sequence
from pathlib import Path
from typing import Any

import duckdb
import pytest

from sigmaduck import IDENTITY, Compiler, FieldMapping, RuleSet, UnsupportedFeature, load_mapping, load_rules_text
from sigmaduck.correlation import CorrelationRule
from sigmaduck.correlation_sql import compile_correlation
from sigmaduck.engine import CorrelationMatch, Dataset, HuntResult, Match, RuleLoadFailure, hunt, load_rules
from sigmaduck.mapping import parse_mapping

from .conftest import table

NINE = dt.datetime(2026, 12, 1, 9)
TS = parse_mapping({"name": "ts", "timestamp": "ts"})  # fields are columns, with a timestamp column
Row = tuple[float, float, tuple[Any, ...], int, int]  # start and end in seconds after 09:00, group, value, events

RULES = "---\n".join(f"title: Rule {n}\nname: {n}\ndetection:\n  s: {{{n}: 1}}\n  condition: s\n" for n in "abc")


def correlation(body: str, name: str = "top", extra: str = "") -> str:
    return f"---\ntitle: {name}\nname: {name}\n{extra}correlation: {{{body}}}\n"


def at(seconds: float) -> str:
    return (NINE + dt.timedelta(seconds=seconds)).isoformat(sep=" ")


def event(t: float | str | None, rules: str = "a", **fields: Any) -> dict[str, Any]:
    """An event at ``t`` seconds after 09:00 (or with that text as its time) that matches
    ``rules``."""
    return {"ts": at(t) if isinstance(t, (int, float)) else t, **{n: int(n in rules) for n in "abc"}, **fields}


def events(*times: float, rules: str = "a", **fields: Any) -> list[dict[str, Any]]:
    return [event(t, rules, **fields) for t in times]


def find(tmp: Path, rules: str, rows: Sequence[dict[str, Any]] | Dataset, mapping: FieldMapping = TS) -> list[CorrelationMatch]:
    """The matches of the last rule in ``rules``. The query runs with bound parameters and
    as inlined SQL, and through ``hunt`` in all modes; all must agree."""
    ds = rows if isinstance(rows, Dataset) else table(duckdb.connect(), rows, tmp)
    loaded = load_rules_text(rules)
    top = loaded[-1]
    assert isinstance(top, CorrelationRule)
    compiled = compile_correlation(Compiler(mapping, schema=ds), RuleSet(loaded).resolve(top))
    q = compiled.query(ds.view)
    got = ds.con.execute(q.text(), q.params()).fetchall()
    assert ds.con.execute(q.inline()).fetchall() == got, q.inline()
    for kw in ({"prefilter": True}, {"prefilter": False}, {"mode": "per-rule"}):
        found: list[CorrelationMatch] = []
        res = hunt(ds, loaded, mapping, on_correlation=found.append, **kw)  # type: ignore[arg-type]
        out = [m for m in found if m.rule is top]
        assert [(m.window_start, m.window_end, m.group, m.value, m.event_count, m.events_by_rule) for m in out] == [compiled.unpack(r) for r in got], kw
        assert res.statuses[-1].matches == len(got)
    return out


def rows(matches: list[CorrelationMatch]) -> list[Row]:
    def seconds(t: dt.datetime) -> float:
        return (t - NINE).total_seconds()

    return [(seconds(m.window_start), seconds(m.window_end), tuple(m.group.values()), m.value, m.event_count) for m in matches]


# --- windows ----------------------------------------------------------------------------


def test_windows_slide(tmp_path: Path) -> None:
    # Three events in 30 seconds, on both sides of 09:05
    data = events(280, 290, 310)
    assert rows(find(tmp_path, RULES + correlation("type: event_count, rules: [a], timespan: 5m, condition: {gte: 3}"), data)) == [(280, 310, (), 3, 3)]
    # The fixed windows of a legacy aggregation split them
    legacy = "title: legacy\ndetection:\n  s: {a: 1}\n  timeframe: 5m\n  condition: s | count() >= 3\n"
    assert hunt(table(duckdb.connect(), data, tmp_path), load_rules_text(legacy), TS).statuses[0].matches == 0


@pytest.mark.parametrize(("last", "found"), [(59.999999, True), (60, True), (60.000001, False)])
@pytest.mark.parametrize(
    "body", ["type: event_count, condition: {gte: 2}", "type: value_count, condition: {field: v, gte: 2}", "type: temporal", "type: temporal_ordered"]
)
def test_events_exactly_one_timespan_apart_are_in_one_window(tmp_path: Path, body: str, last: float, found: bool) -> None:
    got = find(tmp_path, RULES + correlation(f"{body}, rules: [a, b], timespan: 1m"), [event(0, "a", v=1), event(last, "b", v=2)])
    assert rows(got) == ([(0, last, (), 2, 2)] if found else [])


def test_windows_that_share_an_event_are_one_match(tmp_path: Path) -> None:
    rule = RULES + correlation("type: event_count, rules: [a], timespan: 1m, condition: {gte: 3}")
    # 0-60 and 30-90 both hold three events
    assert rows(find(tmp_path, rule, events(0, 30, 60, 90))) == [(0, 90, (), 3, 4)]
    # the value is the highest count of a window, not the number of events in the match
    assert rows(find(tmp_path, rule, events(0, 30, 60, 90, 91, 92, 93))) == [(0, 93, (), 5, 7)]
    assert rows(find(tmp_path, rule, events(0, 10, 20, 200, 210, 220))) == [(0, 20, (), 3, 3), (200, 220, (), 3, 3)]


def test_windows_that_only_overlap_in_time_are_two_matches(tmp_path: Path) -> None:
    # Less than a timespan apart, but no window with events of both bursts holds three
    rule = RULES + correlation("type: event_count, rules: [a], timespan: 10s, condition: {gte: 3}")
    assert rows(find(tmp_path, rule, events(0, 1, 2, 11.5, 12.5, 13.5))) == [(0, 2, (), 3, 3), (11.5, 13.5, (), 3, 3)]
    assert rows(find(tmp_path, rule, events(0, 1, 2, 11, 12, 13))) == [(0, 13, (), 3, 6)]  # 1-11 does


def test_events_with_equal_times(tmp_path: Path) -> None:
    rule = RULES + correlation("type: event_count, rules: [a], timespan: 1s, condition: {gte: 3}")
    assert rows(find(tmp_path, rule, events(5, 5, 5))) == [(5, 5, (), 3, 3)]
    assert rows(find(tmp_path, rule, events(5, 5, 6))) == [(5, 6, (), 3, 3)]


def test_events_without_a_usable_time_are_left_out(tmp_path: Path) -> None:
    rule = RULES + correlation("type: event_count, rules: [a], timespan: 1h, condition: {gte: 1}")
    odd = [None, "", "soon", "infinity", "-infinity", "294247-01-10 04:00:54", "290309-12-22 (BC) 00:00:00"]
    assert rows(find(tmp_path, rule, [event(t) for t in odd] + events(0, 1))) == [(0, 1, (), 2, 2)]
    assert find(tmp_path, rule, [event(t) for t in odd]) == []


def test_first_and_last_year(tmp_path: Path) -> None:
    con = duckdb.connect()
    con.execute("CREATE TABLE events AS SELECT CAST(t AS TIMESTAMP) AS ts, 1 AS a FROM (VALUES ('0001-01-01'), ('9999-12-31 23:59:59.999999')) AS v(t)")
    for condition in ("gte: 1", "eq: 1"):  # look back and forward by one timespan
        got = find(
            tmp_path, RULES + correlation(f"type: event_count, rules: [a], timespan: 365000d, condition: {{{condition}}}"), Dataset.from_relation(con, "events")
        )
        assert [m.window_start.year for m in got] == [1, 9999]


def test_dates_outside_the_range_of_timestamp_are_left_out(tmp_path: Path) -> None:
    con = duckdb.connect()
    con.execute("CREATE TABLE events AS SELECT CAST(t AS DATE) AS ts, 1 AS a FROM (VALUES ('2026-12-01'), ('5877642-06-25 (BC)'), ('5881580-07-10')) AS v(t)")
    rule = RULES + correlation("type: event_count, rules: [a], timespan: 1d, condition: {gte: 1}")
    assert [(m.window_start, m.event_count) for m in find(tmp_path, rule, Dataset.from_relation(con, "events"))] == [(dt.datetime(2026, 12, 1), 1)]


@pytest.mark.parametrize("session", ["UTC", "Asia/Almaty", "America/New_York"])
def test_time_zones(tmp_path: Path, session: str) -> None:
    con = duckdb.connect()
    con.execute(f"SET TimeZone = '{session}'")
    data = [event("2026-12-01T14:00:00+05:00"), event("2026-12-01T09:00:30Z"), event("2026-12-01 09:01:00")]  # without a zone: UTC
    rule = RULES + correlation("type: event_count, rules: [a], timespan: 1m, condition: {gte: 3}")
    assert rows(find(tmp_path, rule, table(con, data, tmp_path))) == [(0, 60, (), 3, 3)]
    con.execute("CREATE TABLE typed AS SELECT TIMESTAMPTZ '2026-12-01 09:00:00+00' + to_seconds(30 * range) AS ts, 1 AS a FROM range(3)")
    assert rows(find(tmp_path, rule, Dataset.from_relation(con, "typed"))) == [(0, 60, (), 3, 3)]


# --- groups -----------------------------------------------------------------------------


def test_group_by_several_fields(tmp_path: Path) -> None:
    rule = RULES + correlation("type: event_count, rules: [a], group-by: [Host, User], timespan: 1m, condition: {gte: 2}")
    data = events(0, 1, Host="h1", User="x") + events(0, Host="h1", User="y") + events(1, Host="h2", User="y") + events(5, 6, 7, Host="h2", User="x")
    got = find(tmp_path, rule, data)
    assert rows(got) == [(0, 1, ("h1", "x"), 2, 2), (5, 7, ("h2", "x"), 3, 3)]
    assert got[0].group == {"Host": "h1", "User": "x"}


def test_events_with_null_in_a_group_by_field_are_left_out(tmp_path: Path) -> None:
    rule = RULES + correlation("type: event_count, rules: [a], group-by: [Host, User], timespan: 1m, condition: {gte: 2}")
    data = events(0, 1, Host=None, User="x") + events(0, 1, Host="h", User=None) + events(0, 1, Host=None, User=None)
    assert find(tmp_path, rule, data) == []
    assert rows(find(tmp_path, rule, data + events(0, 1, Host="h", User=""))) == [(0, 1, ("h", ""), 2, 2)]  # empty text is a value


def test_group_values_compare_exactly(tmp_path: Path) -> None:
    rule = RULES + correlation("type: event_count, rules: [a], group-by: [User], timespan: 1m, condition: {gte: 2}")
    assert find(tmp_path, rule, [event(0, User="Bob"), event(1, User="bob"), event(2, User="bob ")]) == []


def test_without_group_by_all_events_are_one_group(tmp_path: Path) -> None:
    rule = RULES + correlation("type: value_count, rules: [a], timespan: 1m, condition: {field: User, gte: 2}")
    got = find(tmp_path, rule, [event(0, User="x"), event(1, User="y"), event(2, User=None)])
    assert rows(got) == [(0, 2, (), 2, 3)] and got[0].group == {}


# --- counting ---------------------------------------------------------------------------


def test_an_event_that_matches_two_rules_counts_once(tmp_path: Path) -> None:
    rule = RULES + correlation("type: event_count, rules: [a, b], timespan: 1m, condition: {gte: %d}")
    data = [event(0, "ab"), event(1, "a"), event(2, "c")]
    got = find(tmp_path, rule % 2, data)
    assert rows(got) == [(0, 1, (), 2, 2)]
    assert got[0].events_by_rule == {"a": 2, "b": 1}
    assert find(tmp_path, rule % 3, data) == []


def test_value_count_counts_distinct_values(tmp_path: Path) -> None:
    rule = RULES + correlation("type: value_count, rules: [a], group-by: [Host], timespan: 1m, condition: {field: User, gte: 3}")
    data = [event(i, User=u, Host="h") for i, u in enumerate(["x", "x", "y", None, "X"])]
    assert rows(find(tmp_path, rule, data)) == [(0, 4, ("h",), 3, 5)]  # x, y, X; the event without a user is still one of the match
    assert find(tmp_path, rule, data[:-1]) == []


def test_value_count_of_several_fields_counts_combinations(tmp_path: Path) -> None:
    rule = RULES + correlation("type: value_count, rules: [a], timespan: 1m, condition: {field: [User, Host], gte: %d}")
    pairs = [("x", "1"), ("x", "2"), ("y", "1"), ("x", "1"), (None, "3"), ("z", None)]
    data = [event(i, User=u, Host=h) for i, (u, h) in enumerate(pairs)]
    assert [m.value for m in find(tmp_path, rule % 3, data)] == [3]
    assert find(tmp_path, rule % 4, data) == []


@pytest.mark.parametrize(
    ("condition", "expected"),
    [
        # Events at 0, 1, 2, 3 and 8, 5 seconds: the full windows are 0-3 with four events and
        # 3-8 with two. "Two events" is not true of 0-1, because more events follow in time.
        ("gt: 2", [(0, 3, (), 4, 4)]),
        ("gte: 2", [(0, 8, (), 4, 5)]),
        ("lt: 3", [(3, 8, (), 2, 2)]),
        ("lte: 2", [(3, 8, (), 2, 2)]),
        ("eq: 2", [(3, 8, (), 2, 2)]),
        ("eq: 4", [(0, 3, (), 4, 4)]),
        ("eq: 3", []),
        ("neq: 4", [(3, 8, (), 2, 2)]),
        ("neq: 3", [(0, 8, (), 4, 5)]),
        ("gte: 2, lte: 3", [(3, 8, (), 2, 2)]),
        ("gt: 2, lt: 4", []),
        ("lt: 2", []),
    ],
)
def test_every_operator(tmp_path: Path, condition: str, expected: list[Row]) -> None:
    rule = RULES + correlation(f"type: event_count, rules: [a], timespan: 5s, condition: {{{condition}}}")
    assert rows(find(tmp_path, rule, events(0, 1, 2, 3, 8))) == expected


def test_a_full_window_has_the_event_exactly_one_timespan_later(tmp_path: Path) -> None:
    rule = RULES + correlation("type: event_count, rules: [a], timespan: 1m, condition: {lt: 2}")
    assert find(tmp_path, rule, events(0, 60)) == []
    assert rows(find(tmp_path, rule, events(0, 60.000001))) == [(0, 0, (), 1, 1), (60.000001, 60.000001, (), 1, 1)]


def test_a_window_without_events_is_not_found(tmp_path: Path) -> None:
    # "At most 0 values" needs an event without the value; there is no window around nothing
    rule = RULES + correlation("type: value_count, rules: [a], timespan: 5s, condition: {field: User, lt: 1}")
    assert rows(find(tmp_path, rule, [event(0, User="x"), event(60, User=None)])) == [(60, 60, (), 0, 1)]


# --- temporal ---------------------------------------------------------------------------


def test_temporal_needs_all_rules_in_any_order(tmp_path: Path) -> None:
    rule = RULES + correlation("type: temporal, rules: [a, b, c], group-by: [Host], timespan: 1m")
    data = [event(0, "c", Host="h"), event(10, "a", Host="h"), event(50, "b", Host="h"), event(51, "b", Host="h")]
    got = find(tmp_path, rule, [*data, event(10, "a", Host="i"), event(11, "b", Host="i")])
    assert rows(got) == [(0, 51, ("h",), 3, 4)]
    assert got[0].events_by_rule == {"a": 1, "b": 2, "c": 1}


def test_temporal_with_a_condition_counts_rules(tmp_path: Path) -> None:
    rule = RULES + correlation("type: temporal, rules: [a, b, c], timespan: 10s, condition: {%s}")
    data = events(0, 1, 2, rules="a") + events(3, rules="c") + events(60, 61, rules="b")
    assert rows(find(tmp_path, rule % "gte: 2", data)) == [(0, 3, (), 2, 4)]
    assert rows(find(tmp_path, rule % "eq: 1", data)) == [(60, 61, (), 1, 2)]


def test_temporal_one_event_can_stand_for_several_rules(tmp_path: Path) -> None:
    assert rows(find(tmp_path, RULES + correlation("type: temporal, rules: [a, b], timespan: 1s"), [event(0, "ab")])) == [(0, 0, (), 2, 1)]


ORDERED = RULES + correlation("type: temporal_ordered, rules: [a, b], timespan: 1m")


def test_ordered_needs_the_order_of_the_rules(tmp_path: Path) -> None:
    assert rows(find(tmp_path, ORDERED, [event(0, "a"), event(10, "b")])) == [(0, 10, (), 2, 2)]
    assert find(tmp_path, ORDERED, [event(0, "b"), event(10, "a")]) == []
    three = RULES + correlation("type: temporal_ordered, rules: [c, a, b], timespan: 1m")
    assert rows(find(tmp_path, three, [event(0, "c"), event(1, "b"), event(2, "a"), event(3, "b")])) == [(0, 3, (), 3, 4)]
    assert find(tmp_path, three, [event(0, "c"), event(1, "b"), event(2, "a")]) == []


def test_ordered_equal_times_count_as_in_order(tmp_path: Path) -> None:
    # Which of the two came first is not known, and log times are often whole seconds
    assert rows(find(tmp_path, ORDERED, [event(5, "b"), event(5, "a")])) == [(5, 5, (), 2, 2)]


def test_ordered_one_event_is_not_two_steps(tmp_path: Path) -> None:
    assert find(tmp_path, ORDERED, [event(0, "ab")]) == []
    assert rows(find(tmp_path, ORDERED, [event(0, "ab"), event(1, "ab")])) == [(0, 1, (), 2, 2)]


def test_ordered_match_is_from_the_first_to_the_last_step(tmp_path: Path) -> None:
    # The first event is more than a minute before the b, and nothing after the b belongs to it
    assert rows(find(tmp_path, ORDERED, [event(0, "a"), event(50, "a"), event(70, "b"), event(71, "a")])) == [(50, 70, (), 2, 2)]
    # Neither does a b before the first a
    assert rows(find(tmp_path, ORDERED, [event(0, "b"), event(10, "a"), event(20, "b")])) == [(10, 20, (), 2, 2)]
    # Two chains with the same end are one match
    assert rows(find(tmp_path, ORDERED, [event(0, "a"), event(50, "a"), event(55, "b")])) == [(0, 55, (), 2, 3)]


# --- aliases ----------------------------------------------------------------------------


def test_alias_for_fields_with_different_names(tmp_path: Path) -> None:
    body = "type: temporal, rules: [a, b], group-by: [ip, Host], timespan: 1m, aliases: {ip: {a: Source, b: Destination}}"
    data = [
        event(0, "a", Host="h", Source="10.0.0.1", Destination="10.0.0.9"),
        event(1, "b", Host="h", Source="10.0.0.9", Destination="10.0.0.1"),
        event(2, "b", Host="h", Source="10.0.0.1", Destination="10.0.0.2"),
    ]
    got = find(tmp_path, RULES + correlation(body), data)
    assert rows(got) == [(0, 1, ("10.0.0.1", "h"), 2, 2)]
    assert got[0].group == {"ip": "10.0.0.1", "Host": "h"}


def test_an_event_can_be_in_two_groups_through_an_alias(tmp_path: Path) -> None:
    body = "type: event_count, rules: [a, b], group-by: [ip], timespan: 1m, aliases: {ip: {a: Source, b: Destination}}, condition: {gte: 1}"
    addresses = [("x", "y"), ("z", "z"), (None, "w")]
    got = find(tmp_path, RULES + correlation(body), [event(i, "ab", Source=s, Destination=d) for i, (s, d) in enumerate(addresses)])
    assert [(m.group["ip"], m.event_count, m.events_by_rule) for m in got] == [
        ("x", 1, {"a": 1, "b": 0}),
        ("y", 1, {"a": 0, "b": 1}),
        ("z", 1, {"a": 1, "b": 1}),
        ("w", 1, {"a": 0, "b": 1}),
    ]


def test_fields_of_different_types_are_compared_as_text(tmp_path: Path) -> None:
    body = "type: temporal, rules: [a, b], group-by: [port], timespan: 1m, aliases: {port: {a: Port, b: PortText}}"
    data = [event(0, "a", Port=443, PortText=None), event(1, "b", Port=None, PortText="443"), event(1, "b", Port=443, PortText="80")]
    assert rows(find(tmp_path, RULES + correlation(body), data)) == [(0, 1, ("443",), 2, 2)]


def test_alias_for_a_counted_field(tmp_path: Path) -> None:
    body = "type: value_count, rules: [a, b], timespan: 1m, aliases: {user: {a: Subject, b: Target}}, condition: {field: user, gte: 3}"
    data = [event(0, "a", Subject="x", Target="-"), event(1, "b", Subject="-", Target="y"), event(2, "ab", Subject="x", Target="z")]
    got = find(tmp_path, RULES + correlation(body), data)
    assert rows(got) == [(0, 2, (), 3, 3)]  # the last event has two values, but is one event
    assert got[0].events_by_rule == {"a": 2, "b": 2}


# --- log sources ------------------------------------------------------------------------

LOGSOURCES = parse_mapping(
    {
        "timestamp": "ts",
        "logsources": [
            {"name": "sysmon", "category": "process_creation", "conditions": {"EventID": 1}, "fields": {"Image": "Image"}},
            {"name": "security", "category": "process_creation", "conditions": {"EventID": 4688}, "fields": {"Image": "NewProcessName"}},
        ],
    }
)
PROCESS = "title: Process\nname: process\nlogsource: {category: process_creation}\ndetection:\n  s: {Image|endswith: '.exe'}\n  condition: s\n"


def test_group_by_field_in_another_column_for_each_log_source(tmp_path: Path) -> None:
    data = [
        {"ts": at(0), "EventID": 1, "Image": "x.exe", "NewProcessName": None},
        {"ts": at(1), "EventID": 4688, "Image": None, "NewProcessName": "x.exe"},
        {"ts": at(2), "EventID": 4688, "Image": "x.exe", "NewProcessName": "y.exe"},
        {"ts": at(3), "EventID": 5, "Image": "x.exe", "NewProcessName": "x.exe"},
    ]
    rule = PROCESS + correlation("type: event_count, rules: [process], group-by: [Image], timespan: 1m, condition: {gte: 2}")
    assert rows(find(tmp_path, rule, data, LOGSOURCES)) == [(0, 1, ("x.exe",), 2, 2)]


def test_an_event_of_two_log_sources_has_the_fields_of_the_first(tmp_path: Path) -> None:
    entries = [{"name": flag, "conditions": {flag: 1}, "fields": {"User": column}} for flag, column in (("p", "Subject"), ("q", "Target"))]
    rule = RULES + correlation("type: event_count, rules: [a], group-by: [User], timespan: 1m, condition: {gte: 1}")
    data = [event(0, p=1, q=1, Subject="x", Target="y"), event(1, p=0, q=1, Subject="x", Target="y")]
    assert rows(find(tmp_path, rule, data, parse_mapping({"timestamp": "ts", "logsources": entries}))) == [(0, 0, ("x",), 1, 1), (1, 1, ("y",), 1, 1)]


# --- correlations of correlations ---------------------------------------------------------

BRUTE_FORCE = (
    "title: Failed logon\nname: failed\ndetection:\n  s: {EventID: 4625}\n  condition: s\n---\n"
    "title: Logon\nname: logon\ndetection:\n  s: {EventID: 4624}\n  condition: s\n"
    + correlation("type: event_count, rules: [failed], group-by: [User], timespan: 5m, condition: {gte: 3}", "many_failed")
    + correlation("type: temporal_ordered, rules: [many_failed, logon], group-by: [User], timespan: 5m")
)


def logons(user: str, failed: Sequence[float], ok: Sequence[float]) -> list[dict[str, Any]]:
    return [{"ts": at(t), "EventID": 4625, "User": user} for t in failed] + [{"ts": at(t), "EventID": 4624, "User": user} for t in ok]


def test_brute_force_then_logon(tmp_path: Path) -> None:
    data = [
        *logons("x", [0, 10, 20], [30]),  # guessed
        *logons("y", [0, 10], [20]),  # two failures only
        *logons("z", [10, 20, 30], [0]),  # the logon came first
        *logons("w", [0, 10, 20], [320.5]),  # too late: the failures were found at 20
        *logons("v", [0, 10, 20], [320]),
    ]
    got = find(tmp_path, BRUTE_FORCE, data)
    # A match starts when the nested correlation holds, at the third failure
    assert rows(got) == [(20, 320, ("v",), 2, 2), (20, 30, ("x",), 2, 2)]
    assert got[0].events_by_rule == {"many_failed": 1, "logon": 1}


def test_event_count_counts_matches_of_a_nested_correlation(tmp_path: Path) -> None:
    bursts = correlation("type: event_count, rules: [a], group-by: [Host], timespan: 10s, condition: {gte: 3}", "burst")
    data = [*events(0, 1, 2, 3, 4, Host="h"), *events(100, 101, 102, Host="h"), *events(200, 201, Host="h"), *events(50, 51, 52, Host="i")]
    rule = RULES + bursts + correlation("type: event_count, rules: [burst], %s timespan: 10m, condition: {gte: 2}")
    assert rows(find(tmp_path, rule % "group-by: [Host],", data)) == [(2, 102, ("h",), 2, 2)]  # each at its third event
    assert rows(find(tmp_path, rule % "", data)) == [(2, 102, (), 3, 3)]


def test_event_count_counts_a_match_once(tmp_path: Path) -> None:
    one = correlation("type: event_count, rules: [a], timespan: 10s, condition: {gte: %d}", "one")
    two = correlation("type: event_count, rules: [b], timespan: 10s, condition: {gte: 1}", "two")
    top = correlation("type: event_count, rules: [%s], timespan: 1m, condition: {gte: %d}")
    # Two events at the time when the condition first holds are one match
    assert rows(find(tmp_path, RULES + one % 2 + top % ("one", 1), events(0, 0))) == [(0, 0, (), 1, 1)]
    # Matches of two correlations are different, and a match is not the same as its event
    assert rows(find(tmp_path, RULES + one % 1 + two + top % ("one, two", 2), [event(0, "a"), event(5, "b")])) == [(0, 5, (), 2, 2)]
    assert rows(find(tmp_path, RULES + one % 1 + top % ("one, a", 2), events(0))) == [(0, 0, (), 2, 2)]


def test_a_sequence_can_start_as_long_as_the_nested_correlation_holds(tmp_path: Path) -> None:
    # It holds at 5, 10 and 15, and only the last of these is close enough to the b
    inner = correlation("type: event_count, rules: [a], timespan: 10s, condition: {gte: 2}", "inner")
    rule = RULES + inner + correlation("type: temporal_ordered, rules: [inner, b], timespan: 3s")
    assert rows(find(tmp_path, rule, [*events(0, 5, 10, 15), event(17, "b")])) == [(15, 17, (), 2, 2)]


def test_matches_of_matches_of_matches(tmp_path: Path) -> None:
    rule = (
        RULES
        + correlation("type: event_count, rules: [a], timespan: 2s, condition: {gte: 2}", "one")
        + correlation("type: event_count, rules: [one], timespan: 30s, condition: {gte: 2}", "two")
        + correlation("type: event_count, rules: [two, c], group-by: [Host], timespan: 1m, condition: {gte: 2}")
    )
    data = [*events(0, 1, 20, 21, Host="h"), *events(30, rules="c", Host="h")]  # Host is a field of the events, not a group of "two"
    got = find(tmp_path, rule, data)
    assert rows(got) == [(21, 30, ("h",), 2, 2)]
    assert got[0].events_by_rule == {"two": 1, "c": 1}


def test_group_by_of_a_nested_correlation(tmp_path: Path) -> None:
    # "who" is a group of the nested correlation, "Host" a field of its events
    inner = correlation("type: temporal, rules: [a, b], group-by: [who], timespan: 10s, aliases: {who: {a: Subject, b: Target}}", "inner")
    rule = RULES + inner + correlation("type: event_count, rules: [inner], group-by: [who, Host], timespan: 1m, condition: {gte: 1}")
    data = [event(0, "a", Subject="x", Target="-", Host="h1"), event(5, "b", Subject="-", Target="x", Host="h2")]
    assert rows(find(tmp_path, rule, data)) == [(5, 5, ("x", "h2"), 1, 1)]


def test_nested_events_of_a_log_source_without_the_group_by_field(tmp_path: Path) -> None:
    # In events with ID 4688 the image is in NewProcessName, which this data does not have
    process = PROCESS.replace("Image|endswith: '.exe'", "User: x")
    inner = correlation("type: event_count, rules: [process], timespan: 10s, condition: {gte: 1}", "inner")
    rule = process + inner + correlation("type: event_count, rules: [inner], group-by: [Image], timespan: 10s, condition: {gte: 1}")
    data = [{"ts": at(t), "EventID": i, "User": "x", "Image": "x.exe"} for t, i in ((0, 1), (60, 4688))]
    assert rows(find(tmp_path, rule, data, LOGSOURCES)) == [(0, 0, ("x.exe",), 1, 1)]


@pytest.mark.parametrize("rules", ["a, b", "lower, b"])
def test_nested_correlation_that_cannot_match(tmp_path: Path, rules: str) -> None:
    lower = correlation("type: event_count, rules: [a], timespan: 10s, condition: {gte: 1}", "lower")
    inner = correlation(f"type: temporal, rules: [{rules}], timespan: 10s", "inner")
    rule = RULES + lower + inner + correlation("type: event_count, rules: [inner, c], timespan: 1m, condition: {gte: 1}")
    data = [{"ts": at(0), "a": 1, "c": 0}, {"ts": at(1), "a": 0, "c": 1}]  # no column b
    got = find(tmp_path, rule, data)
    assert rows(got) == [(1, 1, (), 1, 1)] and got[0].events_by_rule == {"inner": 0, "c": 1}


# --- names --------------------------------------------------------------------------------


@pytest.mark.parametrize(
    "body", ["type: event_count, condition: {gte: 2}", "type: temporal_ordered", "type: event_count, aliases: {g: {a: g, b: h}}, condition: {gte: 2}"]
)
def test_columns_and_tables_named_like_those_of_the_query(tmp_path: Path, body: str) -> None:
    names = [
        "t",
        "e",
        "i",
        "n",
        "v",
        "g",
        "h",
        "id",
        "k1",
        "r1",
        "r2",
        "m1",
        "c1",
        "s1",
        "x",
        "span",
        "holds",
        "first_t",
        "next_t",
        "cover_t",
        "chain_t",
        "opens",
        "run",
        "match",
    ]
    con = duckdb.connect()
    for name in ("matched", "numbered", "hits", "HITS_1", "chain", "windows", "runs", "fires", "events"):
        same = ", ".join(f"'same' AS {n}" for n in names)
        times = "TIMESTAMP '2026-12-01 09:00:00' + to_seconds(range) AS ts"
        con.execute(f"CREATE OR REPLACE TABLE {name} AS SELECT {times}, 1 - range AS a, range AS b, {same} FROM range(2)")
        for key in ("g", "run", "t", "k1") if "aliases" not in body else ("g",):
            got = find(tmp_path, RULES + correlation(f"{body}, rules: [a, b], group-by: [{key}], timespan: 1m"), Dataset.from_relation(con, name))
            assert rows(got) == [(0, 1, ("same",), 2, 2)], (name, key)


def test_any_text_as_a_name(tmp_path: Path) -> None:
    con = duckdb.connect()
    con.execute(
        """CREATE TABLE events AS SELECT TIMESTAMP '2026-12-01 09:00:00' AS ts, 1 AS a, 'x' AS "a""b; DROP", 'y' AS "window_start", 'z' AS "%s ? $1" """
    )
    fields = ['a"b; DROP', "window_start", "%s ? $1", "value"]
    body = "type: value_count, rules: [\"it's\"], group-by: ['a\"b; DROP', window_start, '%s ? $1'], timespan: 1m, condition: {field: a, gte: 1}"
    rule = "title: t\nname: it's\ndetection:\n  s: {a: 1}\n  condition: s\n" + correlation(body)
    got = find(tmp_path, rule, Dataset.from_relation(con, "events"))
    assert got[0].group == dict(zip(fields, "xyz", strict=False)) and got[0].events_by_rule == {"it's": 1}


# --- rules that do not run ----------------------------------------------------------------


def status(tmp: Path, rules: str, data: Sequence[dict[str, Any]], mapping: FieldMapping = TS) -> tuple[str, str, list[str]]:
    s = hunt(table(duckdb.connect(), data, tmp), load_rules_text(rules), mapping).statuses[-1]
    return s.status, s.reason, s.missing_columns


@pytest.mark.parametrize(
    ("body", "feature"),
    [
        ("type: value_sum, condition: {field: Bytes, gte: 1}", "correlation:value_sum"),
        ("type: value_avg, condition: {field: Bytes, gte: 1}", "correlation:value_avg"),
        ("type: value_percentile, condition: {field: Bytes, percentile: 95, gte: 1}", "correlation:value_percentile"),
        ("type: temporal, condition: a and not b", "correlation:extended-condition"),
        ("type: temporal_ordered, condition: {gte: 1}", "correlation:temporal_ordered-condition"),
    ],
)
def test_unsupported_correlations(tmp_path: Path, body: str, feature: str) -> None:
    state, reason, _ = status(tmp_path, RULES + correlation(f"{body}, rules: [a, b], timespan: 1m"), events(0))
    assert state == "unsupported" and reason.startswith(f"unsupported: {feature}")


def test_problems_of_a_base_rule_are_those_of_the_correlation(tmp_path: Path) -> None:
    top = correlation("type: event_count, rules: [base], timespan: 1m, condition: {gte: 1}")
    base = "title: Base\nname: base\nlogsource: {category: %s}\ndetection:\n  s: {%s}\n  %scondition: s%s\n"
    assert status(tmp_path, base % ("x", "a|expand: '%p%'", "", "") + top, events(0))[:2] == (
        "unsupported",
        "unsupported: modifier:expand (in the rule 'base' it refers to: no value for placeholder(s) %p% in mapping)",
    )
    state, reason, _ = status(tmp_path, base % ("x", "a: 1", "timeframe: 1m\n  ", " | count() > 1") + top, events(0))
    assert state == "unsupported" and reason == "unsupported: correlation-of-aggregation (in the rule 'base' it refers to: '| count() > 1')"
    state, reason, _ = status(tmp_path, base % ("x", "a: 1", "", "") + top, events(0), load_mapping("windows"))
    assert state == "skipped" and "in the rule 'base' it refers to" in reason and "category" in reason


def test_no_timestamp(tmp_path: Path) -> None:
    rule = RULES + correlation("type: event_count, rules: [a], timespan: 1m, condition: {gte: 1}")
    state, reason, _ = status(tmp_path, rule, events(0), IDENTITY)
    assert state == "unsupported" and "timespan-without-timestamp" in reason and "--timestamp" in reason
    assert status(tmp_path, rule, [{"a": 1}]) == ("skipped", "cannot match: referenced columns absent from data", ["ts"])


@pytest.mark.parametrize(
    ("body", "runs", "missing"),
    [
        ("type: event_count, rules: [a], group-by: [Nowhere], condition: {gte: 1}", False, ["Nowhere"]),
        ("type: value_count, rules: [a], condition: {field: Nowhere, gte: 1}", False, ["Nowhere"]),
        ("type: value_count, rules: [a, b], condition: {field: w, gte: 1}, aliases: {w: {a: Nowhere, b: Host}}", True, ["Nowhere"]),
        ("type: event_count, rules: [a, z], condition: {gte: 1}", True, ["z"]),
        ("type: event_count, rules: [z], condition: {gte: 1}", False, ["z"]),
        ("type: temporal, rules: [a, b], group-by: [w], aliases: {w: {a: Nowhere, b: Host}}", False, ["Nowhere"]),
        ("type: temporal, rules: [a, b], group-by: [w], aliases: {w: {a: Nowhere, b: Host}}, condition: {gte: 1}", True, ["Nowhere"]),
        ("type: temporal_ordered, rules: [a, b], group-by: [w], aliases: {w: {a: Nowhere, b: Host}}", False, ["Nowhere"]),
    ],
)
def test_fields_that_the_data_does_not_have(tmp_path: Path, body: str, runs: bool, missing: list[str]) -> None:
    rules = "title: Rule z\nname: z\ndetection:\n  s: {z: 1}\n  condition: s\n---\n" + RULES + correlation(f"{body}, timespan: 1m")
    state, _, columns = status(tmp_path, rules, events(0, 1, Host="h"))
    assert (state, columns) == ("run" if runs else "skipped", missing)


def test_group_by_field_that_the_data_does_not_have_above_nested_correlations(tmp_path: Path) -> None:
    lower = correlation("type: event_count, rules: [a], timespan: 10s, condition: {gte: 1}", "lower")
    inner = correlation("type: temporal, rules: [lower], timespan: 10s", "inner")
    top = correlation("type: temporal, rules: [inner], %s timespan: 1m")
    assert rows(find(tmp_path, RULES + lower + inner + top % "", events(0, 1))) == [(0, 1, (), 1, 2)]
    assert find(tmp_path, RULES + lower + inner + top % "group-by: [Host],", events(0, 1)) == []


def test_references_that_do_not_resolve(tmp_path: Path) -> None:
    state, reason, _ = status(tmp_path, RULES + correlation("type: temporal, rules: [a, nope], timespan: 1m"), events(0))
    assert state == "error" and reason == "<rule> (document 4): the rule 'nope' it refers to is not among the loaded rules"


# --- hunt: which rules are reported ---------------------------------------------------------

TWO_A = "type: event_count, rules: [a], timespan: 1m, condition: {gte: 2}"


def run_all(tmp: Path, rules: str, library: str = "", failures: Sequence[RuleLoadFailure] = ()) -> tuple[HuntResult, list[str], list[str]]:
    """The result, the titles of the detection rules that matched, those of the correlations."""
    matches: list[Match] = []
    found: list[CorrelationMatch] = []
    ds = table(duckdb.connect(), events(0, 1, rules="ab"), tmp)
    lib = load_rules_text(library) if library else []
    res = hunt(ds, load_rules_text(rules), TS, matches.append, on_correlation=found.append, library=lib, load_failures=failures)
    return res, [m.rule.title for m in matches], [m.rule.title for m in found]


def test_rules_of_a_correlation_are_not_reported(tmp_path: Path) -> None:
    res, matches, found = run_all(tmp_path, RULES + correlation(TWO_A))
    assert [(s.rule.title, s.status, s.matches) for s in res.statuses] == [("Rule a", "base", 0), ("Rule b", "run", 2), ("Rule c", "run", 0), ("top", "run", 1)]
    assert matches == ["Rule b", "Rule b"] and found == ["top"]
    assert res.queries == 2  # one for the rules b and c, one for the correlation


def test_generate_reports_them(tmp_path: Path) -> None:
    res, matches, found = run_all(tmp_path, RULES + correlation(TWO_A, extra="generate: true\n"))
    assert matches.count("Rule a") == 2 and found == ["top"] and res.statuses[0].status == "run"


def test_nested_correlations_are_not_reported(tmp_path: Path) -> None:
    nested = correlation(TWO_A, "inner") + correlation("type: event_count, rules: [inner], timespan: 1m, condition: {gte: 1}")
    res, _, found = run_all(tmp_path, RULES + nested)
    assert found == ["top"] and [s.status for s in res.statuses] == ["base", "run", "run", "base", "run"]
    generate = nested.replace("name: top\n", "name: top\ngenerate: true\n")
    assert run_all(tmp_path, RULES + generate)[2] == ["inner", "top"]


def test_library_rules_are_only_used_by_correlations(tmp_path: Path) -> None:
    res, matches, found = run_all(tmp_path, correlation(TWO_A).removeprefix("---\n"), library=RULES)
    assert [s.rule.title for s in res.statuses] == ["top"] and matches == [] and found == ["top"]


def test_only_correlations_that_are_asked_for_hide_rules(tmp_path: Path) -> None:
    inner = correlation(TWO_A, "inner").removeprefix("---\n")
    res, matches, _ = run_all(tmp_path, RULES, library=inner)
    assert [s.status for s in res.statuses] == ["run", "run", "run"] and matches.count("Rule a") == 2
    # Rule a is behind "inner", which is not in the rules either but is used by one of them
    top = correlation("type: event_count, rules: [inner], timespan: 1m, condition: {gte: 1}")
    res, matches, found = run_all(tmp_path, RULES + top, library=inner)
    assert [s.status for s in res.statuses] == ["base", "run", "run", "run"] and "Rule a" not in matches and found == ["top"]


@pytest.mark.parametrize(
    ("search", "reason"),
    [
        ("a|re: 'x(?=y)'", "DuckDB rejects the regular expression 'x(?=y)': Invalid Input Error: invalid perl operator: (?="),
        ("a|cidr: nope", "invalid CIDR 'nope': 'nope' does not appear to be an IPv4 or IPv6 network"),
    ],
)
def test_an_error_in_a_base_rule_is_one_of_the_correlation(tmp_path: Path, search: str, reason: str) -> None:
    """Only of that correlation: the others run, also those of another rule it refers to."""
    bad = f"title: Bad\nname: bad\ndetection:\n  s: {{{search}}}\n  condition: s\n---\n"
    broken = correlation("type: event_count, rules: [a, bad], timespan: 1m, condition: {gte: 1}", "broken")
    res, matches, found = run_all(tmp_path, bad + RULES + broken + correlation(TWO_A))
    assert [(s.rule.title, s.status) for s in res.statuses] == [
        ("Bad", "base"),
        ("Rule a", "base"),
        ("Rule b", "run"),
        ("Rule c", "run"),
        ("broken", "error"),
        ("top", "run"),
    ]
    assert res.statuses[4].reason == f"in the rule 'bad' it refers to: {reason}"
    assert matches == ["Rule b", "Rule b"] and found == ["top"]
    # the same for a rule in the library
    res, matches, found = run_all(tmp_path, (broken + correlation(TWO_A)).removeprefix("---\n"), library=bad + RULES)
    assert [(s.rule.title, s.status) for s in res.statuses] == [("broken", "error"), ("top", "run")] and found == ["top"]
    # generate: true asks for the rule itself, which is then an error too
    generate = broken.replace("name: broken\n", "name: broken\ngenerate: true\n")
    res, matches, found = run_all(tmp_path, bad + RULES + generate + correlation(TWO_A))
    assert [(s.rule.title, s.reason) for s in res.by_status("error")] == [("Bad", reason), ("broken", f"in the rule 'bad' it refers to: {reason}")]
    assert matches.count("Rule a") == 2 and found == ["top"]


def test_a_rule_that_could_not_be_loaded(tmp_path: Path) -> None:
    p = tmp_path / "rules.yml"
    p.write_text(RULES.replace("  condition: s\n---\ntitle: Rule b", "---\ntitle: Rule b") + correlation(TWO_A), encoding="utf-8")
    rules, failures = load_rules([str(p)])
    assert [f.names for f in failures] == [("a",)]
    res = hunt(table(duckdb.connect(), events(0, 1), tmp_path), rules, TS, load_failures=failures)
    assert res.statuses[-1].status == "error" and "the rule 'a' it refers to could not be loaded" in res.statuses[-1].reason


def test_correlation_match(tmp_path: Path) -> None:
    rule = RULES + correlation("type: value_count, rules: [a, b], group-by: [Host], timespan: 5m, condition: {field: User, gte: 2}")
    (m,) = find(tmp_path, rule, [event(0, "a", Host="h", User="x"), event(1.5, "b", Host="h", User="y")])
    assert m == CorrelationMatch(
        rule=m.rule,
        condition="value_count(User) >= 2 by Host within 5m",
        group={"Host": "h"},
        value=2,
        event_count=2,
        events_by_rule={"a": 1, "b": 1},
        window_start=NINE,
        window_end=NINE + dt.timedelta(seconds=1.5),
    )


def test_compiled_without_data() -> None:
    rules = load_rules_text(RULES + correlation("type: temporal, rules: [a, b], group-by: [Host], timespan: 1m"))
    assert isinstance(rules[-1], CorrelationRule)
    tree = RuleSet(rules).resolve(rules[-1])
    compiled = compile_correlation(Compiler(TS), tree)
    assert not compiled.always_false and compiled.columns == {("ts",), ("Host",), ("a",), ("b",)}
    with pytest.raises(UnsupportedFeature, match="timespan-without-timestamp"):
        compile_correlation(Compiler(IDENTITY), tree)
