"""Checks against the pinned SigmaHQ rule set. Skipped unless SIGMAHQ_DIR points to a
checkout made by scripts/fetch_sigmahq.sh (the 'sigmahq' CI job does this)."""

from __future__ import annotations

import os
import re
import sys
from pathlib import Path

import pytest

from sigmaduck.coverage import run_coverage

SIGMAHQ = Path(os.environ.get("SIGMAHQ_DIR", ".sigmahq"))
pytestmark = [pytest.mark.sigmahq, pytest.mark.skipif(not (SIGMAHQ / "rules").is_dir(), reason="SIGMAHQ_DIR not available")]


def test_coverage_of_core_rules() -> None:
    report = run_coverage([SIGMAHQ / "rules"])
    # Measured 100% on the pinned commit; fail loudly if something regresses.
    assert report.percent_ok >= 99.0, report.to_text()
    assert report.count("sql-error") == 0, report.to_text()


def test_no_correlation_rules() -> None:
    """The README says that the pinned commit has no correlation rules. If this fails after
    an update, run ``sigmaduck coverage`` on them and change the README."""
    rules = [p for p in SIGMAHQ.rglob("*") if p.suffix in (".yml", ".yaml") and re.search(r"^\s*correlation\s*:", p.read_text(encoding="utf-8"), re.M)]
    assert rules == []


def test_regression_samples() -> None:
    sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "scripts"))
    from sigmahq_regression import run  # type: ignore[import-not-found]

    report = run(SIGMAHQ)
    counts = report["counts"]
    assert counts.get("fail", 0) == 0, [r for r in report["results"] if r["outcome"] == "fail"]
    assert counts.get("pass", 0) >= 450


def test_prefilter_matches_on_synthetic_events(tmp_path: Path) -> None:
    """Every SigmaHQ Windows rule over the benchmark's synthetic events: pre-filtering by
    log source finds exactly the same (rule, event) pairs as the unfiltered batch mode."""
    sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "benchmarks"))
    from bench import generate  # type: ignore[import-not-found]

    from sigmaduck import load_mapping
    from sigmaduck.engine import Dataset, Match, hunt, load_rules

    data = tmp_path / "events.parquet"
    generate(data, 50_000)
    rules, _ = load_rules([SIGMAHQ / "rules" / "windows"])
    mapping = load_mapping("windows")
    results = {}
    for prefilter in (True, False):
        got: list[tuple[str, int]] = []

        def on_match(m: Match, got: list[tuple[str, int]] = got) -> None:
            got.append((str(m.rule.id), m.event["RecordId"]))

        res = hunt(Dataset([str(data)]), rules, mapping, on_match=on_match, prefilter=prefilter)
        assert len(res.by_status("run")) > 1000
        results[prefilter] = sorted(got)
    assert len(results[True]) > 1000
    assert results[True] == results[False]


def test_coverage_of_unsupported_folder() -> None:
    """SigmaHQ keeps rules no backend handled in 'unsupported/'; most are legacy
    aggregations. 73 of 87 run on the pinned commit; only 'near' stays unsupported."""
    report = run_coverage([SIGMAHQ / "unsupported"])
    features = report.features()
    assert report.count("ok") >= 73, report.to_text()
    assert report.count("sql-error") == 0, report.to_text()
    assert "aggregation" not in features and features["aggregation:near"] == 7, features


def test_aggregation_rule_from_sigmahq(tmp_path: Path) -> None:
    """A SigmaHQ aggregation rule over two log sources (Sysmon 1, Security 4688):
    'selection | count() by CommandLine > 4' in 15-second windows."""
    import datetime as dt
    import json

    from sigmaduck import load_mapping
    from sigmaduck.engine import AggregateMatch, Dataset, hunt, load_rules

    sysmon = {"Channel": "Microsoft-Windows-Sysmon/Operational", "EventID": 1}
    security = {"Channel": "Security", "EventID": 4688}
    net1 = "C:\\Windows\\System32\\net1 user /domain"
    events = [
        # 10:00:00-10:00:15: five "whoami" from both sources, and two "WHOAMI": a
        # separate group (the selection matches case-insensitively, grouping is exact)
        *({**sysmon, "CommandLine": "whoami", "TimeCreated": f"2026-12-01 10:00:0{s}"} for s in (1, 3, 5)),
        {**security, "CommandLine": "whoami", "TimeCreated": "2026-12-01 10:00:07"},
        {**security, "CommandLine": "whoami", "TimeCreated": "2026-12-01 10:00:14.999"},
        *({**sysmon, "CommandLine": "WHOAMI", "TimeCreated": "2026-12-01 10:00:02"} for _ in range(2)),
        # four "tasklist" in the first window, the fifth at 10:00:15, in the next one
        *({**sysmon, "CommandLine": "tasklist", "TimeCreated": f"2026-12-01 10:00:1{s}"} for s in (0, 1, 2, 3)),
        {**sysmon, "CommandLine": "tasklist", "TimeCreated": "2026-12-01 10:00:15"},
        # five "systeminfo", but one comes from a channel the rule does not cover
        *({**security, "CommandLine": "systeminfo", "TimeCreated": f"2026-12-01 10:00:3{s}"} for s in (0, 1, 2, 3)),
        {"Channel": "Application", "EventID": 1, "CommandLine": "systeminfo", "TimeCreated": "2026-12-01 10:00:34"},
        # five "...\net1 user /domain" (CommandLine|endswith) in 10:01:00-10:01:15
        *({**security, "CommandLine": net1, "TimeCreated": f"2026-12-01T10:01:0{s}Z"} for s in range(5)),
    ]
    data = tmp_path / "events.jsonl"
    data.write_text("".join(json.dumps(e) + "\n" for e in events), encoding="utf-8")
    rules, _ = load_rules([SIGMAHQ / "unsupported" / "windows" / "proc_creation_win_correlation_susp_builtin_commands_recon.yml"])
    for kw in ({"prefilter": True}, {"prefilter": False}, {"mode": "per-rule"}):
        got: list[AggregateMatch] = []
        res = hunt(Dataset([str(data)]), rules, load_mapping("windows"), on_aggregate=got.append, **kw)  # type: ignore[arg-type]
        assert [s.status for s in res.statuses] == ["run"]
        assert [(g.window_start, g.window_end, g.group, g.value) for g in got] == [
            (dt.datetime(2026, 12, 1, 10, 0, 0), dt.datetime(2026, 12, 1, 10, 0, 15), {"CommandLine": "whoami"}, 5),
            (dt.datetime(2026, 12, 1, 10, 1, 0), dt.datetime(2026, 12, 1, 10, 1, 15), {"CommandLine": net1}, 5),
        ], kw
