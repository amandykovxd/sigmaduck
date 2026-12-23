"""JSON logs with lines that are not valid JSON, and events that have a key twice (#35).

A hunt must give the same as without the broken lines, plus a warning. DuckDB itself fails on
such a line, or with ``ignore_errors`` reads it as an event of nulls."""

from __future__ import annotations

import gc
import gzip
import json
import random
import re
import tempfile
from collections.abc import Callable
from pathlib import Path

import duckdb
import pytest

from sigmaduck import json_columns
from sigmaduck.engine import Dataset, hunt, load_rules
from sigmaduck.errors import SigmaDuckError
from sigmaduck.json_columns import JsonLog
from sigmaduck.sql import SQL

from .conftest import EXAMPLES
from .test_cli import run
from .test_empty_key import read
from .test_late_fields import view

BOB = b'{"Time": "2026-12-01T09:00:00Z", "User": "bob", "Id": 1}'
EVE = b'{"Time": "2026-12-01T09:01:00Z", "User": "eve", "Id": 2}'
NOBODY = b'{"Time": "2026-12-01T09:02:00Z", "User": null, "Id": 3}'
LOG = [BOB, EVE, NOBODY, BOB, EVE]

BROKEN = {
    "cut off": BOB[:30],
    "cut off before a value": b'{"Time":',  # DuckDB 1 takes the start of the next line as the value then
    "cut off in a list": b'{"Id": [1,',
    "text": b"Log file created at 09:00",
    "text in brackets": b"[2026-12-01 09:00:00] started",
    "half a character": b'{"User": "\\ud83d"}',
    "not UTF-8": b'{"User": "\xff"}',
    "zero bytes": b"\0" * 5000,
    "two events": BOB + BOB,
    "more after the event": BOB + b" x",
    "comma": BOB + b",",
    "single quotes": b"{'User': 'bob'}",
}
RULES = """
title: Bob
detection: {s: {User: bob}, condition: s}
---
title: Not Bob
detection: {s: {User: bob}, condition: not s}
---
title: Nobody
detection: {s: {User: null}, condition: s}
---
title: Count
detection: {s: {User: bob}, condition: not s | count() > 0}
---
title: Base
name: base
detection: {s: {User: null}, condition: not s}
---
title: Correlation
correlation: {type: event_count, rules: [base], group-by: [User], timespan: 1h, condition: {gte: 1}}
"""

Hunt = Callable[..., tuple[int, list[str], list[str]]]


@pytest.fixture
def hunted(tmp_path_factory: pytest.TempPathFactory, capsys: pytest.CaptureFixture[str]) -> Hunt:
    """The exit code of ``hunt``, the matches and the warnings, or the error."""
    rules = tmp_path_factory.mktemp("rules") / "rules.yml"
    rules.write_text(RULES, encoding="utf-8")

    def run_hunt(*data: object, options: tuple[str, ...] = ()) -> tuple[int, list[str], list[str]]:
        capsys.readouterr()
        rc, out = run("hunt", "-r", str(rules), *(arg for d in data for arg in ("-d", str(d))), "--timestamp", "Time", *options)
        err = capsys.readouterr().err
        # DuckDB before 1.3 reads several files in any order
        return rc, sorted(out.splitlines()), re.findall(r"(?:warning|error): (.*)", err)

    return run_hunt


def write(path: Path, *lines: bytes, end: bytes = b"\n") -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    data = b"\n".join(lines) + end
    path.write_bytes(gzip.compress(data) if path.suffix == ".gz" else data)
    return path


def skipped(path: Path, line: int, number: int = 1) -> str:
    if number == 1:
        return f"skipped 1 line that is not valid JSON: line {line} of {path}"
    return f"skipped {number:,} lines that are not valid JSON, the first is line {line} of {path}"


@pytest.mark.parametrize("kind", BROKEN)
def test_kinds(tmp_path: Path, hunted: Hunt, kind: str) -> None:
    clean = hunted(write(tmp_path / "clean.jsonl", *LOG))
    assert (clean[0], len(clean[1]), clean[2]) == (0, 2 + 3 + 1 + 1 + 2, [])
    for at in (0, 2, 5):
        if at == 0 and kind == "two events":
            continue  # DuckDB does not take that for a log with an event in each line then
        log = write(tmp_path / f"{at}.jsonl", *LOG[:at], BROKEN[kind], *LOG[at:])
        assert hunted(log) == (*clean[:2], [skipped(log, at + 1)]), at
    log = write(tmp_path / "end.jsonl", *LOG, BROKEN[kind], end=b"")
    assert hunted(log) == (*clean[:2], [skipped(log, 6)])


@pytest.mark.parametrize("at", [0, 20_479, 20_480, 21_000])
def test_large_log(tmp_path: Path, hunted: Hunt, at: int) -> None:
    """DuckDB detects the columns from the first 20,480 events."""
    lines = [BOB, EVE, *[BOB] * 20_998]
    clean = hunted(write(tmp_path / "clean.jsonl", *lines))
    log = write(tmp_path / "log.jsonl", *lines[:at], BROKEN["cut off"], *lines[at:])
    assert hunted(log) == (0, clean[1], [skipped(log, at + 1)])


def test_several_files(tmp_path: Path, hunted: Hunt) -> None:
    """The files can be of different kinds, and one can have nothing but a broken line."""
    pretty = "\n".join(json.dumps(json.loads(line), indent=1) for line in LOG[3:]).encode()
    for folder in ("clean", "broken"):
        write(tmp_path / folder / "1.json", b"[" + b",\n".join(LOG[:2]) + b"]")
        write(tmp_path / folder / "4.json", pretty)
    write(tmp_path / "clean/2.json", LOG[2])
    broken = write(tmp_path / "broken/2.json", LOG[2], BROKEN["text"], BROKEN["cut off"])
    write(tmp_path / "broken/3.json", BROKEN["zero bytes"], end=b"")
    clean = hunted(tmp_path / "clean/*.json")
    assert len(clean[1]) == 2 + 3 + 1 + 1 + 2
    assert hunted(tmp_path / "broken/*.json") == (0, clean[1], [skipped(broken, 2, 3)])
    assert hunted(*sorted((tmp_path / "broken").iterdir())) == (0, clean[1], [skipped(broken, 2, 3)])


def test_folders(tmp_path: Path, hunted: Hunt) -> None:
    """Folders like day=2026-12-01 are columns, also of the events in a file with a broken line."""
    for folder, lines in (("clean", LOG), ("broken", [*LOG, BROKEN["cut off"]])):
        write(tmp_path / folder / "host=a/day=2026-12-01/log.jsonl", *lines)
        write(tmp_path / folder / "host=b/day=2026-12-02/log.jsonl", *LOG)
    clean = hunted(tmp_path / "clean/*/*/*.jsonl")
    assert json.loads(clean[1][0])["event"]["day"] == "2026-12-01"
    assert hunted(tmp_path / "broken/*/*/*.jsonl") == (0, clean[1], [skipped(tmp_path / "broken/host=a/day=2026-12-01/log.jsonl", 6)])


@pytest.mark.parametrize("broken", ["a[1].jsonl", "a1.jsonl", "b.jsonl"])
def test_file_names(tmp_path: Path, hunted: Hunt, broken: str) -> None:
    """The name of the first file is also a pattern, for the second one."""
    logs = {"a[1].jsonl": LOG[:2], "a1.jsonl": LOG[2:3], "b.jsonl": LOG[3:]}
    for name, lines in logs.items():
        write(tmp_path / "log" / name, *lines, *([BROKEN["cut off"]] if name == broken else []))
    clean = hunted(write(tmp_path / "clean.jsonl", *LOG))
    assert hunted(tmp_path / "log/*.jsonl") == (0, clean[1], [skipped(tmp_path / "log" / broken, len(logs[broken]) + 1)])


@pytest.mark.parametrize("name", ["log.jsonl", "log.jsonl.gz"])
@pytest.mark.parametrize("start", [b"\r\n\n", b"\xef\xbb\xbf"])
def test_line_number(tmp_path: Path, hunted: Hunt, name: str, start: bytes) -> None:
    """Empty lines count, although DuckDB does not see them. A byte order mark is no broken line."""
    if start == b"\xef\xbb\xbf" and duckdb.__version__ < "2.0.1":
        pytest.skip("the byte order mark is a part of the first line for this DuckDB")
    clean = hunted(write(tmp_path / "clean.jsonl", *LOG))
    log = write(tmp_path / name, start + LOG[0] + b"\r", b" \t\r", *LOG[1:], b"", BROKEN["text"] + b"\r", b"", BROKEN["zero bytes"])
    assert hunted(log) == (0, clean[1], [skipped(log, 8 + start.count(b"\n"), 2)])


@pytest.mark.parametrize(
    ("name", "lines"),
    [
        ("log.jsonl", [BROKEN["text"], b"Time;User;Id", b"", b"1", b'"x"']),  # numbers and strings are JSON, but no events
        ("log.jsonl", [BROKEN["zero bytes"]]),
        ("log.jsonl.gz", [BROKEN["cut off"]]),
        ("log.jsonl", [b"", b"1", BOB]),  # DuckDB does not read this, but there is no broken line
        ("log.json", [b"[" + BOB + b",", EVE, b"x"]),
        ("log.json", [b"[", BOB + b",", EVE]),
        ("log.json", [b'{"Records": [', BOB + b",", EVE]),
        ("log.json", [b"{", b'"Id": [', b"1", b"]", b"}", b"{", b'"Id":']),
        ("log.json", [b'{"Id": 1,', b'"Users": [', b'"bob"', b"]}", b"x"]),
    ],
    ids=["text", "zero bytes", "gzip", "number", "array", "array over many lines", "array in an object", "indented", "partly indented"],
)
def test_not_an_event_in_each_line(tmp_path: Path, hunted: Hunt, name: str, lines: list[bytes]) -> None:
    log = write(tmp_path / name, *lines)
    rc, matches, [error] = hunted(log)
    assert (rc, matches) == (2, []) and error.startswith(f"cannot read data ['{log}']: ")
    if re.match(rb"[\[{]\W*$", lines[0]):  # an array or an indented file stays an error next to a file that can be read
        assert hunted(log, write(tmp_path / "good.json", *LOG))[0] == 2


def test_cut_off_gzip_file(tmp_path: Path, hunted: Hunt) -> None:
    log = write(tmp_path / "log.jsonl.gz", *(json.dumps({"Id": i, "User": f"user{i * i}"}).encode() for i in range(5000)))
    log.write_bytes(log.read_bytes()[:9000])
    assert hunted(log)[:2] == (2, [])


# --- failures in the middle of a hunt ---------------------------------------------------


def big(path: Path, first: int, *other: bytes, number: int = 30_000) -> Path:
    """A log that DuckDB does not read as a whole before it gives the first matches."""
    return write(path, *(b'{"Id": %d, "User": "bob", "Text": "%s"}' % (i, b"%06d" % i * 80) for i in range(first, first + number)), *other)


def ids(*data: Path, sample_size: int | None = None) -> tuple[list[int], tuple[str, ...]]:
    """The events with a match, in this order, and the warnings."""
    rules = data[0].parent / "rule.yml"
    rules.write_text("title: Bob\ndetection: {s: {User: bob}, condition: s}\n", encoding="utf-8")
    found: list[int] = []
    ds = Dataset([str(path) for path in data], sample_size=sample_size)
    hunt(ds, load_rules([rules])[0], on_match=lambda m: found.append(m.event["Id"]))
    return found, ds.warnings


TWICE = b'{"Id": 30000, "User": "bob", "User": "eve", "Text": "x"}'
FIRST_VALUE = "an event has the same key twice. Only the first value counts, and values that do not fit the type of their column are null"


def test_after_the_sample(tmp_path: Path) -> None:
    """With a sample size, the hunt finds the broken line. No match may be lost or come twice."""
    log = big(tmp_path / "log.jsonl", 0, BROKEN["cut off"])
    assert ids(log, sample_size=1000) == (list(range(30_000)), (skipped(log, 30_001),))
    log = big(tmp_path / "log.jsonl", 0, BROKEN["cut off"], TWICE)
    assert ids(log, sample_size=1000) == (list(range(30_001)), (skipped(log, 30_001), FIRST_VALUE))
    ds = Dataset([str(log)], sample_size=1000)
    assert (ds.count(), ds.warnings) == (30_001, (skipped(log, 30_001),))


def test_several_large_files(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    logs = [big(tmp_path / "1.jsonl", 0), big(tmp_path / "2.jsonl", 30_000, BROKEN["cut off"])]
    if duckdb.__version__ >= "1.3":
        assert ids(*logs, sample_size=1000) == (list(range(60_000)), (skipped(logs[1], 30_001),))
    # Before 1.3, DuckDB reads several files in any order. A hunt that has given out matches cannot go on then
    monkeypatch.setattr(duckdb, "__version__", "1.2.2")
    ds = Dataset([str(path) for path in logs], sample_size=1000)
    error = duckdb.InvalidInputException("Malformed JSON")
    with pytest.raises(SigmaDuckError, match=r"cannot read data .*Malformed JSON"):
        ds._recover(error, done=1)
    ds._recover(error)
    assert ds.warnings == (skipped(logs[1], 30_001),)


def test_place_in_the_log(tmp_path: Path) -> None:
    """A hunt goes on only if the last event that it gave out is at the same place in the log
    without the broken lines. Here another event comes before it by then."""
    log = big(tmp_path / "log.jsonl", 0, BROKEN["cut off"])
    ds = Dataset([str(log)], sample_size=1000)
    rows = ds.rows(SQL("SELECT * FROM events"), 1000)
    next(rows)
    if ds.warnings:
        pytest.skip("this DuckDB has read the whole log by then")
    big(log, -1, BROKEN["cut off"])
    with pytest.raises(SigmaDuckError, match="cannot read data"):
        list(rows)


@pytest.mark.parametrize("new", [b'{"Id": 9, "User": "bob"}', b'{"Id": "nine", "User": "bob"}', b'{"Id": 9, "User": "bob", "New": 1}'])
def test_log_that_is_written(tmp_path: Path, new: bytes) -> None:
    """New events and a last line that is not complete. Rules are not compiled for new columns."""
    log = write(tmp_path / "log.jsonl", b'{"Id": 1, "User": "bob"}')
    ds = Dataset([str(log)])
    write(log, b'{"Id": 1, "User": "bob"}', new, new[:15], end=b"")
    rules = load_rules([EXAMPLES / "rules"])[0]
    if new == b'{"Id": 9, "User": "bob"}':
        assert ds.count() == 2 and ds.warnings == (skipped(log, 3),)
        hunt(ds, rules)
    else:
        with pytest.raises(SigmaDuckError, match="cannot read data"):
            ds.count()


# --- the same key twice -----------------------------------------------------------------


@pytest.mark.parametrize("sample_size", [None, 1])
def test_same_key_twice(tmp_path: Path, hunted: Hunt, sample_size: int | None) -> None:
    """The first value counts, as in DuckDB with ``ignore_errors``. The event is not a broken line."""
    options = () if sample_size is None else ("--sample-size", str(sample_size))
    clean = hunted(write(tmp_path / "clean.jsonl", *LOG))
    twice = BOB[:-1] + b', "User": "eve", "Id": 7}'
    log = write(tmp_path / "log.jsonl", BOB, EVE, NOBODY, twice, EVE)
    assert hunted(log, options=options) == (0, clean[1], [FIRST_VALUE])
    log = write(tmp_path / "log.jsonl", BOB, EVE, BROKEN["text"], NOBODY, twice, EVE)
    assert hunted(log, options=options) == (0, clean[1], [skipped(log, 3), FIRST_VALUE])
    log = write(tmp_path / "log.json", b"[" + b",\n".join([BOB, EVE, NOBODY, twice, EVE]) + b"]")
    assert hunted(log, options=options) == (0, clean[1], [FIRST_VALUE])
    log = write(tmp_path / "log.json", BOB.replace(b",", b",\n"), EVE, NOBODY, twice.replace(b",", b",\n"), EVE)
    assert hunted(log, options=options) == (0, clean[1], [FIRST_VALUE])


def test_same_key_twice_without_another_key(tmp_path: Path) -> None:
    """DuckDB 1.1.0 and 1.1.1 can crash on this, so sigmaduck needs a later version."""
    ds = Dataset([str(write(tmp_path / "log.jsonl", BOB, b'{"User": "eve", "User": "bob"}'))])
    assert (ds.fetchall(SQL('SELECT "User", Id FROM events')), ds.warnings) == ([("bob", 1), ("eve", None)], (FIRST_VALUE,))


def test_same_key_twice_in_an_object(tmp_path: Path) -> None:
    log = write(tmp_path / "log.jsonl", b'{"a": {"b": 1, "b": 2}, "c": [{"d": "x", "d": "y"}]}', b'{"a": {"b": 3}, "c": []}')
    ds = Dataset([str(log)])
    assert (ds.fetchall(SQL("SELECT a.b, c[1].d FROM events")), ds.warnings) == ([(1, "x"), (3, None)], (FIRST_VALUE,))


def test_same_key_twice_of_two_types(tmp_path: Path) -> None:
    """DuckDB detects a date from the last value, and so reads the first one as null, or before
    1.5.3 not at all. Neither happens without a word."""
    log = write(tmp_path / "log.jsonl", b'{"Id": 1, "Day": "Dec 1", "Day": "2026-12-01"}', b'{"Id": 2, "Day": "2026-12-02"}')
    ds = Dataset([str(log)])
    try:
        [(day,), _] = ds.fetchall(SQL("SELECT Day FROM events"))
    except SigmaDuckError:
        assert duckdb.__version__ < "1.5.3"
    else:
        assert day in (None, "Dec 1") and ds.warnings == (FIRST_VALUE,)


@pytest.mark.parametrize("start", ["", "x"])
def test_half_a_character(tmp_path: Path, start: str) -> None:
    """In its errors, DuckDB cuts off the text of an event, also in the middle of a character."""
    user = start + "ж" * 70
    log = write(tmp_path / "log.jsonl", f'{{"User": "{user}", "User": "bob"}}'.encode())
    ds = Dataset([str(log)])
    assert (ds.fetchall(SQL('SELECT "User" FROM events')), ds.warnings) == ([(user,)], (FIRST_VALUE,))
    log = write(tmp_path / "log.jsonl", b'{"User": 1}', f'{{"User": "{user}"}}'.encode())
    with pytest.raises(SigmaDuckError, match="cannot read data"):
        Dataset([str(log)], sample_size=1).fetchall(SQL('SELECT "User" FROM events'))


# --- the rest of the log ----------------------------------------------------------------


def test_no_value_is_lost(tmp_path: Path, hunted: Hunt) -> None:
    """With ``ignore_errors``, DuckDB would read the text as null if it takes the column for numbers."""
    lines = [b'{"Id": 1, "User": "bob"}', b'{"Id": "nine", "User": "bob"}']
    clean, log = write(tmp_path / "clean.jsonl", *lines), write(tmp_path / "log.jsonl", lines[0], BROKEN["text"], lines[1])
    assert [event["Id"] for event in read(str(log))[1]] == [event["Id"] for event in read(str(clean))[1]] != [1, None]
    for path in (clean, log):
        rc, _, [error] = hunted(path, options=("--sample-size", "1"))
        assert rc == 2 and error.startswith(f"cannot read data ['{path}']: ")


def test_compile(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    clean, log = write(tmp_path / "clean.jsonl", *LOG), write(tmp_path / "log.jsonl", *LOG, BROKEN["cut off"])
    want = run("compile", str(EXAMPLES / "rules"), "-d", str(clean))
    assert "warning" not in capsys.readouterr().err
    assert run("compile", str(EXAMPLES / "rules"), "-d", str(log)) == want
    assert f"[sigmaduck] warning: {skipped(log, 6)}\n" in capsys.readouterr().err


def test_log_without_broken_lines(tmp_path: Path, hunted: Hunt, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(JsonLog, "without_broken_lines", lambda log: pytest.fail("looked for broken lines"))
    log = write(tmp_path / "log.jsonl", *LOG)
    assert hunted(log)[0] == 0
    assert "ignore_errors" not in view(Dataset([str(log)]))


def test_temporary_copy(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Only a file with a broken line is copied. The view can be used as long as its connection."""
    temp = tmp_path / "temp"
    temp.mkdir()
    monkeypatch.setattr(tempfile, "tempdir", str(temp))
    clean, log = write(tmp_path / "clean.jsonl", *LOG), write(tmp_path / "log.jsonl", *LOG, BROKEN["cut off"])
    con = Dataset([str(clean), str(log)]).con
    gc.collect()
    assert con.execute("SELECT count(*) FROM events").fetchone() == (10,)
    assert len([path for path in temp.rglob("*") if path.is_file()]) == 1
    del con
    gc.collect()
    assert not list(temp.iterdir())


def test_random_logs(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """The columns, their types and all values are the same as without the broken lines."""
    monkeypatch.setattr(json_columns, "SAMPLE_SIZE", 2)
    rnd = random.Random(35)
    values = [1, -2.5, True, None, "", "x", '"}', "2026-12-01", "2026-12-01T09:00:00+03:00", "12-25-2026", [], [1, "x"], {"a": 1}, {"a": "x", "b": [{}]}]
    for n in range(80):
        events = [{key: rnd.choice(values) for key in rnd.sample(["", "a", "b c", "User", "Id"], 3)} for _ in range(rnd.randint(1, 6))]
        lines = [json.dumps(event, ensure_ascii=n % 2 == 0).encode() for event in events]
        clean = write(tmp_path / "clean" / f"{n}.jsonl", *lines)
        for _ in range(rnd.randint(1, 4)):
            cut_off = lines[0][: rnd.randint(1, len(lines[0]) - 1)]
            lines.insert(rnd.randint(1, len(lines)), rnd.choice([cut_off, cut_off, *BROKEN.values()]))
        assert read(str(write(tmp_path / "broken" / f"{n}.jsonl", *lines))) == read(str(clean)), lines
