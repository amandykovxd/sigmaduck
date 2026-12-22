"""JSON logs with events that have an empty key, like ``{"": 1, "EventID": 4688}`` (#31).

DuckDB 1 reads that key into a column ``C0`` or ``C3``. DuckDB 2 would read the whole log
into one column of maps. All other columns have to be as they are without the key."""

from __future__ import annotations

import gzip
import json
import random
import re
import tempfile
from collections.abc import Callable
from pathlib import Path
from typing import Any

import duckdb
import pytest

from sigmaduck import engine
from sigmaduck.engine import SAMPLE_SIZE, Dataset
from sigmaduck.errors import SigmaDuckError

from .conftest import EXAMPLES
from .test_cli import run

Event = dict[str, Any]
A = {"EventID": 1, "CommandLine": "whoami", "User": "bob"}
B = {"EventID": 2, "CommandLine": "net user", "Image": "C:\\net.exe"}


def write(path: Path, *events: Event) -> str:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("".join(json.dumps(e) + "\n" for e in events), encoding="utf-8")
    return str(path)


def read(*paths: str) -> tuple[dict[str, str], list[Event]]:
    """The columns with their types, and the events with their values as text."""
    ds = Dataset(paths)
    # DuckDB 2 has a type for keys that are always null. JSON is as good and can hold later values
    columns = {name: "JSON" if ctype == '"NULL"' else ctype for name, ctype in ds.columns if not re.fullmatch(r"C\d+", name)}
    rows = ds.con.execute("SELECT CAST(COLUMNS(*) AS VARCHAR) FROM events").fetchall()
    names = [name for name, _ in ds.columns]
    return columns, [{k: v for k, v in zip(names, row, strict=True) if k in columns} for row in rows]


def with_empty_key(event: Event, value: Any = "x", at: int = 0) -> Event:
    items = list(event.items())
    return dict([*items[:at], ("", value), *items[at:]])


def lines(folder: Path, *events: Event) -> list[str]:
    return [write(folder / "log.jsonl", *events)]


def array(folder: Path, *events: Event) -> list[str]:
    folder.mkdir()
    (folder / "log.json").write_text(json.dumps(events), encoding="utf-8")
    return [str(folder / "log.json")]


def pretty(folder: Path, *events: Event) -> list[str]:
    folder.mkdir()
    (folder / "log.json").write_text("\n".join(json.dumps(e, indent=2) for e in events), encoding="utf-8")
    return [str(folder / "log.json")]


def gzipped(folder: Path, *events: Event) -> list[str]:
    folder.mkdir()
    (folder / "log.jsonl.gz").write_bytes(gzip.compress("".join(json.dumps(e) + "\n" for e in events).encode()))
    return [str(folder / "log.jsonl.gz")]


def files(folder: Path, *events: Event) -> list[str]:
    return [write(folder / f"{i}.jsonl", e) for i, e in enumerate(events)]


def glob(folder: Path, *events: Event) -> list[str]:
    files(folder, *events)
    return [str(folder / "*.jsonl")]


def odd_names(folder: Path, *events: Event) -> list[str]:
    return [write(folder / f"it's [{i}]; *.jsonl", e) for i, e in enumerate(events)]


def folders(folder: Path, *events: Event) -> list[str]:
    """DuckDB makes a column of a folder name like ``host=0``."""
    for i, e in enumerate(events):
        write(folder / f"host={i}" / "log.jsonl", e)
    return [str(folder / "*" / "*.jsonl")]


@pytest.mark.parametrize("where", [(0, 0), (1, 1), (2, 3)], ids=["first", "second", "third"])
@pytest.mark.parametrize("layout", [lines, array, pretty, gzipped, files, glob, odd_names, folders])
def test_same_as_without_the_key(tmp_path: Path, layout: Callable[..., list[str]], where: tuple[int, int]) -> None:
    events = [A, B, {**A, "ports": [80, 443]}]
    want = read(*layout(tmp_path / "without", *events))
    event, at = where
    events[event] = with_empty_key(events[event], at=at)
    assert read(*layout(tmp_path / "with", *events)) == want
    assert list(want[0])[:3] == ["EventID", "CommandLine", "User"] and len(want[1]) == 3


def test_types(tmp_path: Path) -> None:
    event = {
        "number": -1,
        "float": 1.5,
        "large": 2**64,
        "bool": True,
        "text": "x",
        "day": "2026-12-01",
        "time": "09:00:00",
        "zoned": "2026-12-01T09:00:00.250Z",
        "offset": "2026-12-01T09:00:00+03:00",
        "local": "2026-12-01 09:00:00.250",
        "uuid": "3f2504e0-4f89-11d3-9a0c-0305e82c3301",
        "null": None,
        "list": [1, 2],
        "lists": [["2026-12-01"], []],
        "struct": {"a": 1, "b c": {"at": "2026-12-01T09:00:00Z"}, "none": {}},
        "structs": [{"a": 1}, {"b": "x"}],
        "mixed": 1,
        "nested empty key": {"": 1, "a": "x"},
    }
    other = {**event, "mixed": "x"}
    want = read(*lines(tmp_path / "without", event, other))
    got = read(*lines(tmp_path / "with", event, with_empty_key(other)))
    assert got == want
    types = got[0]
    assert (types["number"], types["bool"], types["text"], types["day"], types["list"], types["mixed"]) == (
        "BIGINT",
        "BOOLEAN",
        "VARCHAR",
        "DATE",
        "BIGINT[]",
        "JSON",
    )
    assert types["local"] == "TIMESTAMP" and types["struct"].startswith("STRUCT(a BIGINT, ")


def test_random_logs(tmp_path: Path) -> None:
    rnd = random.Random(31)
    texts = ["", "x", "7", "n/a", 'say "hi"', "back\\slash", "new\nline", "\U0001f600", '": "12-12-2026"']
    times = ["2026-12-01T09:00:00Z", "2026-12-01T09:00:00.5+03:00", "2026-12-01 09:00:00"]
    time = ""  # DuckDB before 1.2 cannot read a log with times in several formats

    def values(depth: int = 0) -> Callable[[], Any]:
        """Something that makes values for one key, mostly of one type."""
        kind = rnd.randrange(9 if depth < 2 else 5)
        if kind == 0:
            return lambda: rnd.randrange(-9, 10**9)
        if kind == 1:
            return lambda: rnd.choice([1.5, 2, True])
        if kind in (2, 3):
            some = texts if kind == 2 else [rnd.choice([time, "2026-12-01", "09:00:00"])]
            return lambda: rnd.choice(some)
        if kind == 4:
            return lambda: None
        one, two = values(depth + 1), values(depth + 1)
        if kind == 5:
            return lambda: rnd.choice([one, two])()
        if kind == 6:
            return lambda: [one() for _ in range(rnd.randrange(3))]
        return lambda: {"a": one(), rnd.choice(["b c", 'd"', ""]): two()}

    for i in range(60):
        time = rnd.choice(times)
        make = {key: values() for key in rnd.sample(["EventID", "a b", 'quote"', "it's", "x.y", "select", "json", "ключ"], rnd.randrange(1, 6))}
        events = [{k: v() for k, v in make.items() if rnd.random() < 0.9} for _ in range(rnd.randrange(2, 7))]
        want = read(write(tmp_path / f"{i}a.jsonl", {k: v() for k, v in make.items()}, *events))
        first = json.loads((tmp_path / f"{i}a.jsonl").read_text(encoding="utf-8").split("\n")[0])
        events[-1] = with_empty_key(events[-1], rnd.choice([1, None, {}]), rnd.randrange(3))
        assert read(write(tmp_path / f"{i}b.jsonl", first, *events)) == want, events


@pytest.mark.parametrize("date", ["12-25-2026", "25-12-2026", "26-12-25", "12-25-2026 09:00:00 AM"])
def test_dates_in_other_formats(tmp_path: Path, date: str) -> None:
    """DuckDB can only detect them. If it cannot, they stay as they are in the log."""
    event = {"at": date, "all": [None, date], "nested": {"at": date}, "12-25-2026": "x"}
    _, [got, _] = read(*lines(tmp_path / "log", event, with_empty_key(A)))
    iso = "2026-12-25 09:00:00" if " " in date else "2026-12-25"
    assert (got["at"], got["12-25-2026"]) in ((date, "x"), (iso, "x"))
    assert date in got["all"] + got["nested"] or iso in got["all"] + got["nested"]


@pytest.mark.parametrize("before", [SAMPLE_SIZE - 1, SAMPLE_SIZE], ids=["last in the sample", "after the sample"])
def test_in_a_long_log(tmp_path: Path, before: int) -> None:
    """DuckDB looks at the first 20,480 events. ``late`` is null in all of them."""
    events = [{"EventID": 1, "late": None}] * before + [{"": 1, "EventID": 2}, {"EventID": 3, "late": "x"}]
    columns, rows = read(*lines(tmp_path / "log", *events))
    assert list(columns) == ["EventID", "late"] and len(rows) == before + 2
    more = write(tmp_path / "more.jsonl", {"EventID": 4, "User": "bob"})  # DuckDB looks at as many events in each file
    assert list(read(str(tmp_path / "log" / "log.jsonl"), more)[0]) == ["EventID", "late", "User"]
    if before < SAMPLE_SIZE:
        assert rows[-1]["late"] in ('"x"', "x")  # JSON or text


def test_keys_that_differ_only_in_case(tmp_path: Path) -> None:
    """DuckDB calls the second one ``user_1``. That column is not there if it cannot be read."""
    _, rows = read(*lines(tmp_path / "log", {"User": "a", "user": "b", "": 1}, {"user": "c"}, {"User": "d"}))
    assert [row["User"] for row in rows] == ["a", None, "d"]
    assert [row.get("user_1") for row in rows] in ([None] * 3, ["b", "c", None])
    assert ("user_1" in rows[0]) == (rows[0].get("user_1") == "b")


def test_a_name_that_sql_cannot_quote(tmp_path: Path) -> None:
    _, rows = read(*lines(tmp_path / "log", {"x\0y": 1, "a": 2, "": 3}))
    assert rows[0]["a"] == "2"


@pytest.mark.parametrize("value", ["x", 1, {}, {"a": 1}, {"a": {}}, {f"k{i}": i for i in range(300)}], ids=lambda v: str(v)[:12])
def test_a_key_named_json(tmp_path: Path, value: Any) -> None:
    want = read(*lines(tmp_path / "without", {"json": value}, {"json": value}))
    assert list(want[0]) == ["json"]
    assert read(*lines(tmp_path / "with", {"json": value}, {"json": value, "": 1})) == want


MANY = [{f"k{i}": 1} for i in range(300)]


@pytest.mark.parametrize("events", [MANY, [{"json": 1}, *MANY], [{}, {}]], ids=["too many keys", "one of them is json", "no other key"])
def test_logs_that_stay_one_column(tmp_path: Path, events: list[Event]) -> None:
    columns, rows = read(*lines(tmp_path / "log", *events, {"": 1}))
    assert list(columns) in (["json"], []) and len(rows) == len(events) + 1  # DuckDB 1 has only a column C0 for the second one


def test_a_line_with_null(tmp_path: Path) -> None:
    path = tmp_path / "log.jsonl"
    path.write_text(f"{json.dumps(A)}\nnull\n{json.dumps(with_empty_key(A))}\n", encoding="utf-8")
    columns, rows = read(str(path))
    assert list(columns) == list(A) and [row["EventID"] for row in rows] == ["1", None, "1"]


def test_other_logs_are_not_read_again(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    def fail(*args: Any) -> None:
        raise AssertionError("not needed")

    monkeypatch.setattr(engine, "_columns_without_empty_key", fail)
    for i, event in enumerate([A, {**A, "Extra": {"": 1}}, {"json": "x"}, {"json": {"a": 1}}, {**A, "json": {}}]):
        assert "json" in event or list(read(write(tmp_path / f"{i}.jsonl", A, event))[0])[:3] == list(A)
        assert read(write(tmp_path / f"{i}.jsonl", event))[1]


def test_no_copy_is_left(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    temporary = tmp_path / "job=12"  # DuckDB must not make a column of this
    temporary.mkdir()
    monkeypatch.setattr(tempfile, "tempdir", str(temporary))
    assert list(read(*lines(tmp_path / "log", with_empty_key(A)))[0]) == list(A)
    assert list(temporary.iterdir()) == []
    monkeypatch.setattr(tempfile, "tempdir", str(tmp_path / "missing"))
    if duckdb.__version__ >= "2":
        with pytest.raises(SigmaDuckError, match="cannot read data"):
            read(str(tmp_path / "log" / "log.jsonl"))


def test_hunt(tmp_path: Path) -> None:
    """All example rules, also aggregations and correlations, find the same."""
    data = EXAMPLES / "data" / "events.jsonl"
    events = [json.loads(line) for line in data.read_text(encoding="utf-8").splitlines()]
    events[3] = with_empty_key(events[3])
    found = []
    for path in (str(data), write(tmp_path / "log.jsonl", *events)):
        rc, out = run("hunt", "-r", str(EXAMPLES / "rules"), "-d", path, "-m", "windows")
        matches = [json.loads(line) for line in out.splitlines()]
        for m in matches:
            m["event"] = {k: v for k, v in m.get("event", {}).items() if not re.fullmatch(r"C\d+", k)}
        assert rc == 0 and matches
        found.append(matches)
    assert found[0] == found[1]
