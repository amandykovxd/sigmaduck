"""Fields and values that a JSON log only has after the events that DuckDB detects the columns
from, the first 20,480 of each file (#33). Most tests lower that number."""

from __future__ import annotations

import json
import random
import re
import statistics
from collections.abc import Callable
from pathlib import Path
from typing import Any

import duckdb
import pytest

from sigmaduck import json_columns
from sigmaduck.engine import Dataset

from .conftest import EXAMPLES, rule_yaml
from .test_cli import run
from .test_empty_key import Event, folders, read, with_empty_key, write

A = {"EventID": 1, "Time": "2026-12-01T09:00:00Z"}


@pytest.fixture
def small(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(json_columns, "SAMPLE_SIZE", 2)


def view(ds: Dataset) -> str:
    [(sql,)] = ds.con.execute("SELECT sql FROM duckdb_views() WHERE view_name = 'events'").fetchall()
    return str(sql)


def told(ds: Dataset) -> bool:
    """Whether DuckDB is told the columns."""
    return re.search(r"\bcolumns\W+=", view(ds)) is not None


def matches(tmp_path: Path, data: str, *columns: str, options: tuple[str, ...] = ()) -> int:
    """The number of matches of one rule for each column, which must have the value x."""
    rules, mapping = tmp_path / "rules", tmp_path / "mapping.yml"
    rules.mkdir(exist_ok=True)
    for i in range(len(columns)):
        (rules / f"{i}.yml").write_text(rule_yaml(f"s: {{field{i}: x}}\ncondition: s"), encoding="utf-8")
    mapping.write_text(json.dumps({"fields": {f"field{i}": column.split(".") for i, column in enumerate(columns)}}), encoding="utf-8")
    rc, out = run("hunt", "-r", str(rules), "-d", data, "-m", str(mapping), *options)
    assert rc == 0
    return len(out.splitlines())


def test_after_20480_events(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    log = write(tmp_path / "log.jsonl", *[A] * 20_480, {**A, "ImagePath": "x"})
    assert [name for name, *_ in duckdb.execute(f"DESCRIBE SELECT * FROM '{log}'").fetchall()] == list(A)  # else SAMPLE_SIZE is wrong
    assert matches(tmp_path, log, "ImagePath") == 1
    assert matches(tmp_path, log, "ImagePath", options=("--sample-size", "20481")) == 1
    assert "warning" not in capsys.readouterr().err
    assert matches(tmp_path, log, "ImagePath", options=("--sample-size", "20480")) == 0
    assert "warning: no rule found the columns it needs. Columns in the first 20,480 events of each file: EventID, Time\n" in capsys.readouterr().err


def check(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, *events: Event) -> dict[str, str]:
    """The columns and values must be the same as if all events were in the sample."""
    log = write(tmp_path / "log.jsonl", *events)
    want = read(log)
    with monkeypatch.context() as m:
        m.setattr(json_columns, "SAMPLE_SIZE", 2)
        got = read(log)
    assert got == want, events
    return got[0]


@pytest.mark.parametrize(
    ("early", "late", "ctype"),
    [
        ({}, {"x": "a"}, "VARCHAR"),
        ({"x": None}, {"x": "a"}, "VARCHAR"),
        ({"x": None}, {"x": {"a": None}}, "STRUCT(a JSON)"),
        ({"x": []}, {"x": "a"}, "JSON"),
        ({"x": 1}, {"x": 1.5}, "DOUBLE"),
        ({"x": 1}, {"x": "a"}, "JSON"),
        ({"x": "2026-12-01"}, {"x": "n/a"}, "VARCHAR"),
        ({"x": "2026-12-01"}, {"x": "2026-12-01", "y": 1}, "DATE"),
        ({"x": {"a": 1}}, {"x": {"b c": "a"}}, 'STRUCT(a BIGINT, "b c" VARCHAR)'),
        ({"x": {"a": 1}}, {"x": "a"}, "JSON"),
        ({"x": [1]}, {"x": [1.5]}, "DOUBLE[]"),
    ],
)
def test_late_values(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, early: Event, late: Event, ctype: str) -> None:
    assert check(tmp_path, monkeypatch, {**A, **early}, {**A, **early}, {**A, **late})["x"] == ctype


def test_random_logs(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    rnd = random.Random(33)
    texts = ["", "x", "7", "n/a", 'say "hi"', "back\\slash", "new\nline", "\U0001f600", "null", "2026-12-01"]
    keys = ["EventID", "a b", 'quote"', "it's", "x.y", "select", "json", "ключ", "DATE", "MAP(", ""]

    def values(depth: int = 0) -> Callable[[], Any]:
        """Something that makes values for one key, mostly of one type."""
        kind = rnd.randrange(9 if depth < 2 else 5)
        if kind == 0:
            return lambda: rnd.randrange(-9, 10**9)
        if kind == 1:
            return lambda: rnd.choice([1.5, 2, True])
        if kind in (2, 3):
            some = texts if kind == 2 else [rnd.choice(["2026-12-01T09:00:00Z", "2026-12-01", "09:00:00"])]
            return lambda: rnd.choice(some)
        if kind == 4:
            return lambda: None
        one, two = values(depth + 1), values(depth + 1)
        if kind == 5:
            return lambda: rnd.choice([one, two])()
        if kind == 6:
            return lambda: [one() for _ in range(rnd.randrange(3))]
        return lambda: {"a": one(), rnd.choice(["b c", 'd"', "NULL"]): two()}

    for _ in range(80):
        make = {key: values() for key in rnd.sample(keys, 7)}
        early = rnd.sample(list(make), rnd.randrange(1, 5))
        events = [{k: v() for k, v in make.items() if (k in early or i > 2) and rnd.random() < 0.8} for i in range(rnd.randrange(3, 9))]
        check(tmp_path, monkeypatch, *events)


@pytest.mark.parametrize("time", [A["Time"], "25-12-2026 09:00:00", "2026-12-01T09:00:00+03:00"])
def test_view_if_the_sample_is_right(tmp_path: Path, small: None, time: str) -> None:
    """DuckDB goes on as before then, with the same types."""
    log = write(tmp_path / "log.jsonl", *[{**A, "Time": time, "n": None}] * 5, {"EventID": 2})
    ds = Dataset([log])
    assert not told(ds) and ds.sample_size is None
    assert dict(ds.columns)["Time"] == duckdb.execute(f"DESCRIBE SELECT Time FROM '{log}'").fetchall()[0][1]


@pytest.mark.parametrize("date", ["12-25-2026", "25-12-2026", "26-12-25", "12-25-2026 09:00:00 AM"])
def test_dates_in_other_formats(tmp_path: Path, small: None, date: str) -> None:
    """DuckDB knows them only if it is not told the types. So they become ISO 8601, except in lists and objects."""
    event = {"at": date, "all": [None, date], "s": {"DATE": date, "a DATE, b": 1}, "TIMESTAMP": "2026-12-01T09:00:00Z", "iso": "2026-12-01 09:00:00"}
    _, rows = read(write(tmp_path / "log.jsonl", event, event, {**event, "late": 1}))
    assert [row["late"] for row in rows] == [None, None, "1"]
    iso = "2026-12-25 09:00:00" if " " in date else "2026-12-25"
    for row in rows:
        assert row["at"] == iso and date in row["all"] and date in row["s"] and row["TIMESTAMP"] == "2026-12-01T09:00:00Z"
        assert "a DATE, b" in row["s"] and row["iso"] == "2026-12-01 09:00:00"


@pytest.mark.parametrize("time", ["2026-12-25 09:0{}:00", "25-12-2026 09:0{}:00", "12-25-2026 09:0{}:00 AM", "26-12-25 09:0{}:00", "2026-12-25T09:0{}:00Z"])
def test_time_windows(tmp_path: Path, small: None, time: str) -> None:
    rule = tmp_path / "rule.yml"
    rule.write_text(rule_yaml("s: {EventID: 1}\ntimeframe: 5m\ncondition: s | count() > 3"), encoding="utf-8")
    events = [{"EventID": 1, "At": time.format(i), "Ingested": "2026-12-25T12:00:00Z"} for i in (0, 1, 2, 4, 5, 6)]
    found = [run("hunt", "-r", str(rule), "-d", write(tmp_path / "log.jsonl", *events, e), "--timestamp", "At") for e in ({"EventID": 2}, {"late": 1})]
    assert found[0] == found[1] and '"window_start": "2026-12-25T09:00:00"' in found[1][1] and '"value": 4' in found[1][1]


@pytest.mark.parametrize("offset", ["Z", "+03:00", "-0530", "+00:45"])
def test_offsets(tmp_path: Path, small: None, offset: str) -> None:
    """DuckDB 1.5.2 to 1.5.6 would ignore them if it was told the types."""
    time = f"2026-12-01T09:00:00{offset}"
    ds = Dataset([write(tmp_path / "log.jsonl", *[{**A, "Time": time}] * 2, {"Time": time, "late": 1})])
    seconds = {"Z": 0, "+03:00": 10_800, "-0530": -19_800, "+00:45": 2_700}[offset]
    assert told(ds)
    ds.con.execute("SET TimeZone = 'UTC'")
    assert ds.con.execute("SELECT DISTINCT epoch(CAST(Time AS TIMESTAMPTZ)) FROM events").fetchall() == [(1_796_115_600 - seconds,)]


def test_hunt(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """All example rules, also aggregations and correlations, find the same. DuckDB before 1.3
    reads fractions of a second only right if it is told the types."""
    data = EXAMPLES / "data" / "events.jsonl"
    events = [json.loads(line) for line in data.read_text(encoding="utf-8").splitlines()]
    late = write(tmp_path / "log.jsonl", *events[:-1], {**events[-1], "late": "x"})
    found = []
    for path in (str(data), late):
        rc, out = run("hunt", "-r", str(EXAMPLES / "rules"), "-d", path, "-m", "windows")
        found.append([json.loads(line) for line in re.sub(r"\.\d+", "", out).splitlines()])
        assert rc == 0 and found[0]
        monkeypatch.setattr(json_columns, "SAMPLE_SIZE", len(events) - 1)
    for match in found[1]:
        match.get("event", {}).pop("late", None)
    assert found[0] == found[1]


@pytest.mark.parametrize("kind", ["lines", "array", "array of lines", "indented"])
def test_formats(tmp_path: Path, small: None, kind: str) -> None:
    """DuckDB before 1.3 is told if each line is an event, because it is slow otherwise."""
    events = [A, A, {**A, "ImagePath": "x"}]
    lines = "\n".join(json.dumps(event) for event in events)
    text = {
        "lines": lines,
        "array": json.dumps(events),
        "array of lines": f"[{lines}]".replace("}\n", "},\n"),
        "indented": "\n".join(json.dumps(event, indent=1) for event in events),
    }[kind]
    (tmp_path / "lines.json").write_text(lines, encoding="utf-8")
    (tmp_path / "other.json").write_text(text, encoding="utf-8")
    for name, found in (("other.json", 1), ("*.json", 2)):
        log = str(tmp_path / name)
        ds = Dataset([log])
        assert told(ds) and ("newline_delimited" in view(ds)) == (kind == "lines" and duckdb.__version__ < "1.3")
        assert matches(tmp_path, log, "ImagePath") == found


def test_in_one_of_many_files(tmp_path: Path, small: None) -> None:
    """DuckDB has an option for the number of files that it looks at, 32 by default."""
    for i in range(41):
        write(tmp_path / "logs" / f"{i:02}.jsonl", A, A, {**A, "ImagePath": "x"} if i == 40 else A)
    assert matches(tmp_path, str(tmp_path / "logs" / "*.jsonl"), "ImagePath") == 1


def test_folders(tmp_path: Path, small: None) -> None:
    """DuckDB makes a column of a folder name like ``host=0``, also if there is such a key."""
    [glob] = folders(tmp_path / "logs", A, A)
    write(tmp_path / "logs" / "host=1" / "log.jsonl", A, A, {**A, "ImagePath": "x", "host": "y"})
    columns, rows = read(glob)
    assert set(columns) == {"EventID", "Time", "ImagePath", "host"}
    assert sorted(row["host"] for row in rows) == ["0", "1", "1", "1"]


@pytest.mark.parametrize("path", [("k299",), ("data", "k299")], ids=["events", "objects"])
def test_many_kinds(tmp_path: Path, small: None, path: tuple[str, ...]) -> None:
    """DuckDB would read the log into one column of maps, or the objects as maps."""
    kinds: list[Event] = [{f"k{i}": "x"} for i in range(300)]
    log = write(tmp_path / "log.jsonl", A, A, *({**A, **(kind if len(path) == 1 else {"data": kind})} for kind in kinds))
    ds = Dataset([log])
    assert ds.column_type(path) == "VARCHAR" and "MAP(" not in str(ds.columns)
    assert matches(tmp_path, log, ".".join(path).upper()) == 1


def test_maps(tmp_path: Path, small: None) -> None:
    """If an object is a map in the sample, it stays one, but others do not become maps."""
    labels, data = ({f"{k}{i}": "x" for i in range(300)} for k in "lk")
    early = {"labels": labels, "data": dict(list(data.items())[:20])}
    columns, _ = read(write(tmp_path / "log.jsonl", early, early, {"labels": labels, "data": data}))
    assert columns["labels"] == "MAP(VARCHAR, VARCHAR)"
    assert columns["data"].startswith("STRUCT(") and "k299 VARCHAR" in columns["data"]


@pytest.mark.parametrize(
    "late",
    [
        {"s": {"User": "x", "user": 2}},
        {"s": {"User": "x", "": 2}},
        {"s": {"": {"": 1}, "User": "x"}},
        {"": 1, "C2": 1, "s": {"User": "x"}},
        {"s": {"a\0b": 1, "User": "x"}},
    ],
    ids=["case", "empty", "first", "column", "NUL"],
)
def test_names_that_duckdb_cannot_have(tmp_path: Path, small: None, late: Event) -> None:
    log = write(tmp_path / "log.jsonl", A, A, late, {**A, "ImagePath": "x"})
    assert matches(tmp_path, log, "ImagePath", "s.User") == 2


def test_too_many_different_keys(tmp_path: Path, small: None, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
    """DuckDB would take too long to look at all events, so the columns come from the sample."""
    log = write(tmp_path / "log.jsonl", *({**A, "User": "x", "ids": {f"id{i}": 1}} for i in range(9)), {"ImagePath": "x"})
    keys_per_byte = 14 / statistics.mean(len(line) for line in Path(log).read_text(encoding="utf-8").splitlines())
    warning = "warning: 2 rules need columns that are not in the first 2 events of each file (see --sample-size), 2 of them were skipped\n"
    high, low = keys_per_byte * 1.001, keys_per_byte * 0.999
    for most, options, found in ((high, (), 10), (low, (), 9), (low, ("--sample-size", "9"), 9), (low, ("--sample-size", "10"), 10)):
        monkeypatch.setattr(json_columns, "MAX_KEYS", most)
        assert matches(tmp_path, log, "User", "ImagePath", "nowhere", options=options) == found
        err = capsys.readouterr().err
        assert "skipped 1," in err if found == 10 else "skipped 2," in err
        assert ("warning" in err) == (most == low) and (warning in err) == (most == low and options == ())


def test_too_many_columns(tmp_path: Path, small: None) -> None:
    """The columns of the sample are better than one column of maps."""
    ds = Dataset([write(tmp_path / "log.jsonl", {"a": 1}, {"a": 1}, {f"k{i}": 1 for i in range(10_001)})])
    assert not told(ds) and ds.sample_size == 2 and ds.columns == [("a", "BIGINT")]


def test_null_in_the_sample(tmp_path: Path) -> None:
    """DuckDB 2 would read all later values as null, without a warning."""
    early, late = {"a": None, "s": {"a": None}}, {"a": "x", "s": {"a": "x"}}
    for name, events in {"log": [early, late], "empty": [with_empty_key(early), late]}.items():
        assert matches(tmp_path, write(tmp_path / f"{name}.jsonl", *events), "a", "s.a", options=("--sample-size", "1")) == 2


def test_sample_size(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    log = write(tmp_path / "log.jsonl", A, {"ImagePath": "x"})
    rule = tmp_path / "rule.yml"
    rule.write_text(rule_yaml("s: {ImagePath: x}\ncondition: s"), encoding="utf-8")
    two = tmp_path / "two.yml"
    two.write_text(rule_yaml("a: {ImagePath: x}\nb: {EventID: 1}\ncondition: a or b"), encoding="utf-8")
    for options, found in ((("--sample-size", "1"), 1), ((), 2)):
        out = run("hunt", "-r", str(two), "-d", log, *options)[1]
        warning = "warning: 1 rules need columns that are not in the first 1 events of each file (see --sample-size), 0 of them were skipped\n"
        assert len(out.splitlines()) == found and (warning in capsys.readouterr().err) == (found == 1)
    missing = "-- columns not in the first 1 events of each file (treated as no match): ImagePath\n"
    assert missing in run("compile", str(rule), "-d", log, "--sample-size", "1")[1]
    assert "-- columns not in" not in run("compile", str(rule), "-d", log)[1]
    for size in ("0", "-1"):
        assert run("hunt", "-r", str(rule), "-d", log, "--sample-size", size) == (2, "")
        assert f"error: the sample size must be at least 1, not {size}\n" in capsys.readouterr().err
    parquet = str(tmp_path / "log.parquet")
    con = duckdb.connect()
    con.execute(f"COPY (SELECT * FROM '{log}') TO '{parquet}'")
    con.execute(f"CREATE TABLE t AS FROM '{log}'")
    assert Dataset([log], sample_size=1).sample_size == 1
    assert Dataset([parquet], sample_size=1).sample_size is None and Dataset.from_relation(con, "t").sample_size is None


@pytest.mark.parametrize("key", ["", "x"])
def test_broken_line(tmp_path: Path, capsys: pytest.CaptureFixture[str], key: str) -> None:
    """Without a sample size it is found when the log is opened. With one, DuckDB must not look
    at later events, but it reads 2,048 at a time."""
    log = write(tmp_path / "log.jsonl", *({key: 1, f"k{i}": "x"} for i in range(300)), *[A] * 4096)
    with open(log, "a", encoding="utf-8") as f:
        f.write('{"EventID": \n')
    ds = Dataset([log], sample_size=300)
    assert told(ds) and {f"k{i}" for i in range(300)} <= {name for name, _ in ds.columns}
    assert ds.warnings == () and Dataset([log]).warnings
    assert run("hunt", "-r", str(EXAMPLES / "rules"), "-d", log) == (0, "")
    assert f"warning: skipped 1 line that is not valid JSON: line 4397 of {log}\n" in capsys.readouterr().err
