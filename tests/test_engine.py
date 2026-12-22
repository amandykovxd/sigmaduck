from __future__ import annotations

import json
from datetime import datetime, timedelta, timezone
from pathlib import Path

import duckdb
import pyarrow as pa
import pyarrow.parquet as pq
import pytest

from sigmaduck import SigmaDuckError, load_mapping, load_rule_text
from sigmaduck.engine import Dataset, Match, compile_for_dataset, detect_format, hunt, load_rules
from sigmaduck.sql import literal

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


@pytest.mark.parametrize("prefilter", [True, False])
@pytest.mark.parametrize(("mode", "batch_size"), [("batch", 250), ("batch", 2), ("batch", 1), ("per-rule", 0)])
def test_hunt_modes_agree(dataset: Dataset, mode: str, batch_size: int, prefilter: bool) -> None:
    got: dict[str, list[int]] = {}

    def on_match(m: Match) -> None:
        got.setdefault(m.rule.title, []).append(m.event["id"])

    res = hunt(dataset, _rules(), mode=mode, batch_size=batch_size, on_match=on_match, prefilter=prefilter)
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


# --- log-source pre-filtering -------------------------------------------------------

SRC_EVENTS = [
    {"id": 0, "Channel": "A", "EventID": 1, "Image": "x.exe"},
    {"id": 1, "Channel": "A", "EventID": 2, "Image": "x.exe"},
    {"id": 2, "Channel": "B", "EventID": 1, "Image": "x.exe"},
    {"id": 3, "Channel": "B", "EventID": 2, "Image": "y.exe"},
    {"id": 4, "Channel": None, "EventID": 1, "Image": "x.exe"},
    {"id": 5, "Channel": "A", "EventID": None, "Image": None},
]

# Two entries for one category whose conditions overlap (event 0 satisfies both), a
# category of its own, and a catch-all without conditions.
SRC_MAPPING = {
    "name": "overlap",
    "logsources": [
        {"name": "by_channel", "category": "proc", "conditions": {"Channel": "A"}},
        {"name": "by_eid", "category": "proc", "conditions": {"EventID": 1}},
        {"name": "other", "category": "other", "conditions": {"Channel": "B", "EventID": [1, 2]}},
        {"name": "any", "fallback": True},
    ],
}

SRC_RULES = {
    "proc_x": ("{category: proc}", "s:\n  Image: x.exe\ncondition: s"),
    "proc_not_y": ("{category: proc}", "s:\n  Image: y.exe\ncondition: not s"),
    "other_x": ("{category: other}", "s:\n  Image: x.exe\ncondition: s"),
    "other_any": ("{category: other}", "s:\n  Image|exists: true\ncondition: s"),
    "any_y": ("{product: whatever}", "s:\n  Image: y.exe\ncondition: s"),
}


def _src_matches(ds: Dataset, **kw: object) -> list[tuple[str, int]]:
    from sigmaduck.mapping import parse_mapping

    rules = [load_rule_text(rule_yaml(d, ls).replace("title: test", f"title: {n}")) for n, (ls, d) in SRC_RULES.items()]
    got: list[tuple[str, int]] = []
    hunt(ds, rules, parse_mapping(SRC_MAPPING), on_match=lambda m: got.append((m.rule.title, m.event["id"])), **kw)  # type: ignore[arg-type]
    return sorted(got)


def test_prefilter_matches_equal_unfiltered_and_per_rule(tmp_path: Path) -> None:
    p = tmp_path / "e.jsonl"
    p.write_text("".join(json.dumps(e) + "\n" for e in SRC_EVENTS), encoding="utf-8")
    ds = Dataset([str(p)])
    expected = _src_matches(ds, mode="per-rule")
    # event 0 satisfies both proc sources but is reported once per rule
    assert expected == [
        ("any_y", 3),
        ("other_any", 2),
        ("other_any", 3),
        ("other_x", 2),
        ("proc_not_y", 0),
        ("proc_not_y", 1),
        ("proc_not_y", 2),
        ("proc_not_y", 4),
        ("proc_not_y", 5),
        ("proc_x", 0),
        ("proc_x", 1),
        ("proc_x", 2),
        ("proc_x", 4),
    ]
    for batch_size in (1, 2, 3, 100):
        assert _src_matches(ds, batch_size=batch_size) == expected
        assert _src_matches(ds, batch_size=batch_size, prefilter=False) == expected


def test_prefilter_query_with_mixed_sources_in_one_chunk(tmp_path: Path) -> None:
    from sigmaduck.engine import HIT_COLUMN, prefilter_query, source_groups
    from sigmaduck.mapping import parse_mapping

    p = tmp_path / "e.jsonl"
    p.write_text("".join(json.dumps(e) + "\n" for e in SRC_EVENTS), encoding="utf-8")
    ds = Dataset([str(p)])
    rules = [load_rule_text(rule_yaml(d, ls).replace("title: test", f"title: {n}")) for n, (ls, d) in SRC_RULES.items()]
    compiled, _ = compile_for_dataset(rules, ds, parse_mapping(SRC_MAPPING))
    assert [[c.rule.title for c in g] for g in source_groups(compiled)] == [["proc_x", "proc_not_y"], ["other_x", "other_any"], ["any_y"]]
    # all rules in one query: several source conditions become boolean columns
    q = prefilter_query(compiled, ds.view)
    cur = ds.con.execute(q.text(), q.params())
    cols = [d[0] for d in cur.description or []]
    assert cols == [HIT_COLUMN, "id", "Channel", "EventID", "Image"]
    got = sorted((compiled[h].rule.title, row[1]) for row in cur.fetchall() for h in row[0] if h is not None)
    assert got == _src_matches(ds, mode="per-rule")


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


@pytest.mark.parametrize(("mode", "prefilter"), [("batch", True), ("batch", False), ("per-rule", True)])
def test_a_regex_that_duckdb_rejects_is_an_error_of_that_rule(dataset: Dataset, mode: str, prefilter: bool) -> None:
    """RE2 has no lookahead and no backreferences. All other rules run as if the rules
    with such patterns were not there."""
    rejected = {
        "lookahead": ("s:\n  CommandLine|re: 'cmd(?!\\.exe)'\ncondition: s", r"'cmd(?!\\.exe)': Invalid Input Error: invalid perl operator: (?!"),
        "backreference": ("s:\n  Image|re|i: '(w)\\1'\ncondition: s | count() > 0", r"'(?i)(w)\\1': Invalid Input Error: invalid escape sequence: \1"),
    }
    first, *others = _rules()
    rules = [first, *(load_rule_text(rule_yaml(d).replace("title: test", f"title: {name}")) for name, (d, _) in rejected.items()), *others]
    got: dict[str, list[int]] = {}
    res = hunt(dataset, rules, mode=mode, prefilter=prefilter, on_match=lambda m: got.setdefault(m.rule.title, []).append(m.event["id"]))
    assert {k: sorted(v) for k, v in got.items()} == EXPECTED
    assert {s.rule.title: s.reason for s in res.by_status("error")} == {k: f"DuckDB rejects the regular expression {v}" for k, (_, v) in rejected.items()}
    assert {c.rule.title for c in compile_for_dataset(rules, dataset)[0]} == set(EXPECTED)


@pytest.mark.parametrize(("mode", "prefilter"), [("batch", True), ("batch", False), ("per-rule", True)])
def test_values_duckdb_cannot_bind_are_an_error_of_that_rule(dataset: Dataset, mode: str, prefilter: bool) -> None:
    """An integer outside 128 bits and a lone surrogate (half of an escaped emoji) cannot
    be bound by DuckDB. Only the rules holding them are errors; the other rules still run.
    The complete pair is read as the emoji."""
    big = "170141183460469231731687303715884105728"  # 2^127
    too_small = "-170141183460469231731687303715884105729"  # -2^127 - 1
    surrogates = r'"\ud83d\ude00"'
    half = r'"\ud83d"'
    emoji = {
        "emoji_contains": f"s:\n  CommandLine|contains: {surrogates}\ncondition: s",
        "emoji_re": f"s:\n  CommandLine|re: {surrogates}\ncondition: s",
    }
    rejected = {
        "huge_eq": ("s:\n  EventID: " + big + "\ncondition: s", "integer is outside the range of 128-bit integers"),
        "tiny_gt": ("s:\n  EventID|gt: " + too_small + "\ncondition: s", "integer is outside the range of 128-bit integers"),
        "huge_count": ("s:\n  EventID: 1\ncondition: s | count() > " + big, "integer is outside the range of 128-bit integers"),
        "half_contains": (f"s:\n  CommandLine|contains: {half}\ncondition: s", "lone surrogate U+D83D"),
        "half_re": (f"s:\n  CommandLine|re: {half}\ncondition: s", "lone surrogate U+D83D"),
    }
    first, *others = [*_rules(), *(load_rule_text(rule_yaml(d).replace("title: test", f"title: {name}")) for name, d in emoji.items())]
    rules = [first, *(load_rule_text(rule_yaml(d).replace("title: test", f"title: {name}")) for name, (d, _) in rejected.items()), *others]
    got: dict[str, list[int]] = {}
    res = hunt(dataset, rules, mode=mode, prefilter=prefilter, on_match=lambda m: got.setdefault(m.rule.title, []).append(m.event["id"]))
    assert {k: sorted(v) for k, v in got.items()} == EXPECTED
    errors = {s.rule.title: s.reason for s in res.by_status("error")}
    assert errors.keys() == rejected.keys()
    for name, (_, reason) in rejected.items():
        assert reason in errors[name], (name, errors[name])
    assert {c.rule.title for c in compile_for_dataset(rules, dataset)[0]} == {*EXPECTED, *emoji}


def test_a_rejected_regex_in_a_part_that_cannot_match(dataset: Dataset) -> None:
    """The data has no column Nope, so the pattern is not in the SQL and the rule can run."""
    rule = load_rule_text(rule_yaml("a:\n  CommandLine|re: 'cmd(?!x)'\n  Nope: x\nb:\n  CommandLine|contains: whoami\ncondition: a or b"))
    res = hunt(dataset, [rule])
    assert [(s.status, s.matches, s.missing_columns) for s in res.statuses] == [("run", 1, ["Nope"])]


def test_a_rejected_regex_does_not_abort_the_transaction_of_the_caller() -> None:
    con = duckdb.connect()
    con.execute("CREATE TABLE t (a VARCHAR)")
    con.execute("BEGIN")
    con.execute("INSERT INTO t VALUES ('xy')")
    rules = [load_rule_text(rule_yaml(f"s:\n  a|{s}\ncondition: s")) for s in ("re: 'x(?=y)'", "contains: x")]
    res = hunt(Dataset.from_relation(con, "t"), rules)
    assert [(s.status, s.matches) for s in res.statuses] == [("error", 0), ("run", 1)]


def test_load_rules_reports_failures(tmp_path: Path) -> None:
    (tmp_path / "ok.yml").write_text(rule_yaml("s:\n  a: 1\ncondition: s"), encoding="utf-8")
    (tmp_path / "bad.yml").write_text("title: [", encoding="utf-8")
    (tmp_path / "filter.yml").write_text("title: f\nfilter: {rules: [x]}\n", encoding="utf-8")
    (tmp_path / "notes.txt").write_text("ignored", encoding="utf-8")
    rules, failures = load_rules([tmp_path])
    assert len(rules) == 1
    assert sorted((Path(f.path).name, f.feature) for f in failures) == [("bad.yml", None), ("filter.yml", "sigma-filter")]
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


def test_is_empty(tmp_path: Path) -> None:
    log = tmp_path / "log.jsonl"
    log.write_text("", encoding="utf-8")
    assert Dataset([str(log)]).is_empty()
    log.write_text('{"a": 1}\n', encoding="utf-8")
    ds = Dataset([str(log)])
    assert not ds.is_empty()
    log.unlink()
    assert not ds.is_empty()  # there was something, but it cannot be read


def test_no_progress_bar_on_own_connections(tmp_path: Path) -> None:
    # DuckDB prints the bar to stdout, where it would end up between the JSONL lines
    p = tmp_path / "e.jsonl"
    p.write_text(json.dumps({"x": 1}) + "\n", encoding="utf-8")
    setting = "SELECT current_setting('enable_progress_bar')"
    assert Dataset([str(p)]).con.execute(setting).fetchall() == [(False,)]
    con = duckdb.connect()  # a caller's connection keeps its settings
    con.execute("SET enable_progress_bar = true")
    assert Dataset([str(p)], con=con).con.execute(setting).fetchall() == [(True,)]


def test_from_relation() -> None:
    con = duckdb.connect()
    con.execute("CREATE TABLE t AS SELECT 'C:\\a\\cmd.exe' AS Image")
    ds = Dataset.from_relation(con, "t")
    res = hunt(ds, [load_rule_text(rule_yaml("s:\n  Image|endswith: cmd.exe\ncondition: s"))])
    assert res.total_matches == 1


def test_timestamptz_columns_are_hunted_as_utc(tmp_path: Path) -> None:
    # 14:00 at +05:00 is 09:00 UTC. Events must have it as a datetime in UTC, whatever
    # the machine's time zone is and whether or not pytz is installed.
    p = tmp_path / "tz.parquet"
    duckdb.connect().execute(f"COPY (SELECT TIMESTAMPTZ '2026-12-01 14:00:00+05:00' AS TimeCreated, 'whoami /all' AS CommandLine) TO {literal(str(p))}")
    ds = Dataset([str(p)])
    assert ds.column_type(("TimeCreated",)) == "TIMESTAMP WITH TIME ZONE"  # `compile --data` prints SQL for the file as it is
    events: list[dict] = []  # type: ignore[type-arg]
    res = hunt(ds, [load_rule_text(rule_yaml("s:\n  CommandLine|contains: whoami\ncondition: s"))], on_match=lambda m: events.append(m.event))
    assert res.total_matches == 1
    assert [e["TimeCreated"] for e in events] == [datetime(2026, 12, 1, 9, 0, 0, tzinfo=timezone.utc)]
    assert events[0]["TimeCreated"].utcoffset() == timedelta(0)
