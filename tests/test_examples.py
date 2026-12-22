"""The example rules and data in examples/ (used in the README): exact expected matches."""

from __future__ import annotations

import datetime as dt

from sigmaduck import load_mapping
from sigmaduck.engine import AggregateMatch, CorrelationMatch, Dataset, Match, hunt, load_rules

from .conftest import EXAMPLES

EXPECTED = {
    # RecordIds, see examples/data/make_events.py
    "PowerShell With Encoded Command": [1, 4],  # -enc and an en-dash -EncodedCommand; not "-Encoding"
    "Office Application Spawning A Shell": [1, 2],
    "LSASS Memory Dump Via Comsvcs MiniDump": [3],
    "Outbound Connection From Script Host To Public IP": [6, 9],  # 172.20.x and fe80:: are filtered
    "Run Key Pointing To User-Writable Folder": [10],  # 14 has the right fields but the wrong channel
    "Certutil Used To Download A File": [12],  # Security 4688 via NewProcessName
}
# Aggregation rule: (window start, group, distinct accounts, events). 10.20.4.99 has
# j.doe, a.smith, b.jones and c.lee (j.doe twice; the machine account WS-0142$ is
# filtered); 10.20.4.17 has one account only.
EXPECTED_GROUPS = {
    "Failed Logons For Many Accounts From One Source": [(dt.datetime(2026, 12, 1, 9, 40), {"IpAddress": "10.20.4.99"}, 4, 5)],
}
# Correlation rule: (window start and end, group, rules, events, events per rule). At
# 09:41:40.250 the fourth account is tried, which is password spraying, and this still
# holds at 09:42:15; the logon follows at 09:43:02.700. Compared in whole seconds, because
# DuckDB before 1.3 reads ".250" in a JSON file as 250 microseconds.
EXPECTED_CORRELATIONS = {
    "Password Spraying Followed By A Logon": [
        (
            dt.datetime(2026, 12, 1, 9, 41, 40),
            dt.datetime(2026, 12, 1, 9, 43, 2),
            {"IpAddress": "10.20.4.99"},
            2,
            3,
            {"password_spraying": 2, "network_logon": 1},
        )
    ],
}
ONLY_FOR_CORRELATIONS = {"Failed Logon", "Network Logon", "Password Spraying"}


def test_example_hunt() -> None:
    rules, failures = load_rules([EXAMPLES / "rules"])
    assert not failures
    got: dict[str, list[int]] = {}
    groups: dict[str, list[tuple[object, ...]]] = {}
    correlations: dict[str, list[tuple[object, ...]]] = {}

    def on_match(m: Match) -> None:
        got.setdefault(m.rule.title, []).append(m.event["RecordId"])

    def on_aggregate(m: AggregateMatch) -> None:
        assert m.window_end - m.window_start == dt.timedelta(minutes=5)
        groups.setdefault(m.rule.title, []).append((m.window_start, m.group, m.value, m.event_count))

    def on_correlation(m: CorrelationMatch) -> None:
        start, end = (t.replace(microsecond=0) for t in (m.window_start, m.window_end))
        correlations.setdefault(m.rule.title, []).append((start, end, m.group, m.value, m.event_count, m.events_by_rule))

    for mode, prefilter in (("batch", True), ("batch", False), ("per-rule", False)):
        got.clear()
        groups.clear()
        correlations.clear()
        ds = Dataset([str(EXAMPLES / "data" / "events.jsonl")])
        mapping = load_mapping("windows")
        res = hunt(ds, rules, mapping, on_match=on_match, on_aggregate=on_aggregate, on_correlation=on_correlation, mode=mode, prefilter=prefilter)
        assert {k: sorted(v) for k, v in got.items()} == EXPECTED
        assert groups == EXPECTED_GROUPS
        assert correlations == EXPECTED_CORRELATIONS
        assert {s.rule.title: s.status for s in res.statuses if s.status != "run"} == dict.fromkeys(ONLY_FOR_CORRELATIONS, "base")
