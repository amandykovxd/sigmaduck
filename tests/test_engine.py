from __future__ import annotations

import json
from pathlib import Path

import duckdb
import pyarrow as pa
import pyarrow.parquet as pq
import pytest

from sigmaduck import SigmaDuckError, load_mapping, load_rule_text
from sigmaduck.engine import Dataset, Match, detect_format, hunt, load_rules

from .conftest import rule_yaml

EVENTS = [
    {"id": i, "Image": img, "CommandLine": cmd, "EventID": eid}
    for i, (img, cmd, eid) in enumerate(
        [
            ("C:\\w\\cmd.exe", "cmd /c whoami", 1),
            ("C:\\w\\powershell.exe", "powershell -enc AAA", 1),
            ("C:\\w\\rundll32.exe", "rundll32 comsvcs.dll MiniDump", 1),
            ("C:\\w\\cmd.exe", "cmd /c dir", 4688),
            ("C:\\w\\notepad.exe", "notepad", 1),
        ]
    )
]

RULES = {
    "cmd": "s:\n  Image|endswith: cmd.exe\ncondition: s",
    "whoami": "s:\n  CommandLine|contains: whoami\ncondition: s",
    "enc": "s:\n  CommandLine|windash|contains: ' -enc '\ncondition: s",
    "eid1_not_cmd": "s:\n  EventID: 1\nf:\n  Image|endswith: cmd.exe\ncondition: s and not f",
    "never": "s:\n  NoSuchColumn: x\ncondition: s",
}


def _rules() -> list:  # type: ignore[type-arg]
    return [load_rule_text(rule_yaml(d).replace("title: test", f"title: {name}\nid: {name}")) for name, d in RULES.items()]


@pytest.fixture(params=["jsonl", "parquet"])
def dataset(request: pytest.FixtureRequest, tmp_path: Path) -> Dataset:
    if request.param == "jsonl":
        p = tmp_path / "e.jsonl"
        p.write_text("".join(json.dumps(e) + "\n" for e in EVENTS), encoding="utf-8")
    else:
        p = tmp_path / "e.parquet"
        pq.write_table(pa.Table.from_pylist(EVENTS), p)
    return Dataset([str(p)])


EXPECTED = {"cmd": [0, 3], "whoami": [0], "enc": [1], "eid1_not_cmd": [1, 2, 4]}


@pytest.mark.parametrize(("mode", "batch_size"), [("batch", 250), ("batch", 2), ("batch", 1), ("per-rule", 0)])
def test_hunt_modes_agree(dataset: Dataset, mode: str, batch_size: int) -> None:
    got: dict[str, list[int]] = {}

    def on_match(m: Match) -> None:
        got.setdefault(m.rule.title, []).append(m.event["id"])

    res = hunt(dataset, _rules(), mode=mode, batch_size=batch_size, on_match=on_match)
    assert {k: sorted(v) for k, v in got.items()} == EXPECTED
    assert res.total_matches == 7
    st = {s.rule.title: s for s in res.statuses}
    assert st["never"].status == "skipped" and st["never"].missing_columns == ["NoSuchColumn"]
    assert all(st[k].status == "run" for k in EXPECTED)
    expected_queries = {"per-rule": 4, "batch": -(-4 // batch_size) if batch_size else 0}
    assert res.queries == expected_queries[mode]


def test_match_events_do_not_leak_internal_column(dataset: Dataset) -> None:
    events: list[dict] = []  # type: ignore[type-arg]
    hunt(dataset, _rules(), on_match=lambda m: events.append(m.event))
    assert events and all("__sigmaduck_rule_hits" not in e for e in events)
    assert set(events[0]) == {"id", "Image", "CommandLine", "EventID"}


def test_hunt_statuses_for_bad_rules(tmp_path: Path) -> None:
    p = tmp_path / "e.jsonl"
    p.write_text(json.dumps({"a": 1}) + "\n", encoding="utf-8")
    ds = Dataset([str(p)])
    rules = [
        load_rule_text(rule_yaml("s:\n  a|bogus: 1\ncondition: s")),
        load_rule_text(rule_yaml("s:\n  a|exists: maybe\ncondition: s")),
        load_rule_text(rule_yaml("s:\n  a: 1\ncondition: s", "{product: linux}")),
    ]
    res = hunt(ds, rules, mapping=load_mapping("windows"))
    assert [s.status for s in res.statuses] == ["skipped", "skipped", "skipped"]
    res = hunt(ds, rules)
    assert [s.status for s in res.statuses] == ["unsupported", "error", "run"]
    assert res.total_matches == 1


def test_load_rules_reports_failures(tmp_path: Path) -> None:
    (tmp_path / "ok.yml").write_text(rule_yaml("s:\n  a: 1\ncondition: s"), encoding="utf-8")
    (tmp_path / "bad.yml").write_text("title: [", encoding="utf-8")
    (tmp_path / "corr.yml").write_text("title: c\ncorrelation: {type: event_count}\n", encoding="utf-8")
    (tmp_path / "notes.txt").write_text("ignored", encoding="utf-8")
    rules, failures = load_rules([tmp_path])
    assert len(rules) == 1
    assert sorted((Path(f.path).name, f.feature) for f in failures) == [("bad.yml", None), ("corr.yml", "correlation-rule")]
    with pytest.raises(SigmaDuckError):
        load_rules([tmp_path / "missing"])


def test_detect_format() -> None:
    assert detect_format("x/*.parquet") == "parquet"
    assert detect_format("a.JSONL") == "json"
    assert detect_format("a.ndjson.gz") == "json"
    with pytest.raises(SigmaDuckError):
        detect_format("a.csv")


def test_dataset_errors(tmp_path: Path) -> None:
    with pytest.raises(SigmaDuckError):
        Dataset([])
    with pytest.raises(SigmaDuckError):
        Dataset(["a.parquet", "b.jsonl"])
    with pytest.raises(SigmaDuckError):
        Dataset([str(tmp_path / "nothing-here-*.parquet")])


def test_dataset_glob_and_union_by_name(tmp_path: Path) -> None:
    (tmp_path / "a.jsonl").write_text(json.dumps({"x": "1"}) + "\n", encoding="utf-8")
    (tmp_path / "b.jsonl").write_text(json.dumps({"y": "2"}) + "\n", encoding="utf-8")
    ds = Dataset([str(tmp_path / "*.jsonl")])
    assert ds.count() == 2
    assert {c for c, _ in ds.columns} == {"x", "y"}
    assert ds.column_type(("X",)) == "VARCHAR"  # DuckDB identifiers are case-insensitive
    assert ds.column_type(("nope",)) is None
    assert ds.column_type(("nope", "deeper")) is None
    assert ds.string_columns() == [("x",), ("y",)]


def test_dataset_path_with_quote_is_escaped(tmp_path: Path) -> None:
    d = tmp_path / "it's here"
    d.mkdir()
    (d / "e.jsonl").write_text(json.dumps({"x": 1}) + "\n", encoding="utf-8")
    assert Dataset([str(d / "e.jsonl")]).count() == 1


def test_from_relation() -> None:
    con = duckdb.connect()
    con.execute("CREATE TABLE t AS SELECT 'C:\\a\\cmd.exe' AS Image")
    ds = Dataset.from_relation(con, "t")
    res = hunt(ds, [load_rule_text(rule_yaml("s:\n  Image|endswith: cmd.exe\ncondition: s"))])
    assert res.total_matches == 1
