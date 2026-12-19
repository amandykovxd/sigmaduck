"""The example rules and data in examples/ (used in the README): exact expected matches."""

from __future__ import annotations

from sigmaduck import load_mapping
from sigmaduck.engine import Dataset, Match, hunt, load_rules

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


def test_example_hunt() -> None:
    rules, failures = load_rules([EXAMPLES / "rules"])
    assert not failures
    got: dict[str, list[int]] = {}

    def on_match(m: Match) -> None:
        got.setdefault(m.rule.title, []).append(m.event["RecordId"])

    for mode, prefilter in (("batch", True), ("batch", False), ("per-rule", False)):
        got.clear()
        ds = Dataset([str(EXAMPLES / "data" / "events.jsonl")])
        res = hunt(ds, rules, load_mapping("windows"), on_match=on_match, mode=mode, prefilter=prefilter)
        assert {k: sorted(v) for k, v in got.items()} == EXPECTED
        assert all(s.status == "run" for s in res.statuses)
