"""Rule values and field names must never be able to change the shape of the SQL."""

from __future__ import annotations

import json
from pathlib import Path

import duckdb
import pytest
from hypothesis import HealthCheck, given, settings
from hypothesis import strategies as st

from sigmaduck import Compiler, load_rule_text
from sigmaduck.engine import Dataset
from sigmaduck.rule import AllOf, DetectionItem, LogSource, SigmaRule
from sigmaduck.sql import SQL, Param, column_ref, literal, quote_ident

# Any Unicode text except lone surrogates (not encodable as UTF-8 at all).
TEXT = st.text(st.characters(blacklist_categories=("Cs",)), max_size=60)

NASTY = [
    "'; DROP TABLE events; --",
    "' OR '1'='1",
    "\\'; SELECT 1; --",
    "a'b''c'''",
    '"; DROP TABLE events; --',
    "$1 ? ?? $$ $tag$",
    "%_%_\\%\\_",
    "\x00nul\x00",
    "line1\nline2\r\n\ttab",
    "😀 emoji and ä ö ü ß İ",
    "\u202eRTL override",
    "' ESCAPE '' --",
    "*?\\*\\?\\\\",
    "",
]

con = duckdb.connect()


@given(TEXT)
def test_literal_roundtrips(s: str) -> None:
    assert con.execute(f"SELECT {literal(s)}").fetchone() == (s,)


@pytest.mark.parametrize("s", NASTY)
def test_literal_roundtrips_nasty(s: str) -> None:
    assert con.execute(f"SELECT {literal(s)}").fetchone() == (s,)


@pytest.mark.parametrize("v", [0, -1, 2**62, 1.5, -0.25, True, False, None, float("inf"), float("-inf")])
def test_literal_scalars(v: object) -> None:
    assert con.execute(f"SELECT {literal(v)}").fetchone() == (v,)  # type: ignore[arg-type]


def test_literal_nan() -> None:
    row = con.execute(f"SELECT isnan({literal(float('nan'))})").fetchone()
    assert row == (True,)


@given(TEXT.filter(lambda s: s != "" and "\x00" not in s))
def test_quote_ident_roundtrips(name: str) -> None:
    cur = con.execute(f"SELECT 1 AS {quote_ident(name)}")
    assert cur.description[0][0] == name


def test_quote_ident_rejects_nul_and_empty() -> None:
    with pytest.raises(ValueError):
        quote_ident("a\x00b")
    with pytest.raises(ValueError):
        quote_ident("")
    with pytest.raises(ValueError):
        column_ref(())


def test_sql_builder_keeps_values_out_of_text() -> None:
    q = SQL("x = ", Param("'; DROP TABLE t; --"), " AND y = ", Param(3))
    assert q.text() == "x = ? AND y = ?"
    assert q.params() == ["'; DROP TABLE t; --", 3]
    assert q.inline() == "x = '''; DROP TABLE t; --' AND y = 3"


def _rule(field: str, modifiers: tuple[str, ...], value: str) -> SigmaRule:
    return SigmaRule(
        title="t",
        id=None,
        level=None,
        status=None,
        logsource=LogSource(),
        detections={"sel": AllOf((DetectionItem(field, modifiers, (value,)),))},
        conditions=("sel",),
    )


@pytest.fixture(scope="module")
def nasty_db(tmp_path_factory: pytest.TempPathFactory) -> Dataset:
    """A table whose column *names* and *values* are the nasty strings."""
    tmp: Path = tmp_path_factory.mktemp("nasty")
    rows = [{"id": i, "v": s, "c": s} for i, s in enumerate(NASTY)]
    p = tmp / "events.jsonl"
    p.write_text("".join(json.dumps(r) + "\n" for r in rows), encoding="utf-8")
    db = duckdb.connect()
    return Dataset([str(p)], con=db)


def _ids(ds: Dataset, q: SQL, inline: bool) -> list[int]:
    cur = ds.con.execute(q.inline()) if inline else ds.con.execute(q.text(), q.params())
    cols = [d[0] for d in cur.description]
    return sorted(dict(zip(cols, r, strict=True))["id"] for r in cur.fetchall())


@pytest.mark.parametrize("inline", [False, True], ids=["params", "inlined"])
@pytest.mark.parametrize("i", range(len(NASTY)))
def test_nasty_values_match_exactly_themselves(nasty_db: Dataset, i: int, inline: bool) -> None:
    """|cased equality on each nasty value returns exactly that row, both with bound
    parameters and with the inlined SQL shown by `sigmaduck compile`."""
    s = NASTY[i]
    rule = _rule("v", ("cased",), _sigma_escape(s))
    q = Compiler(schema=nasty_db).compile(rule).query(nasty_db.view)
    assert _ids(nasty_db, q, inline) == [j for j, t in enumerate(NASTY) if t == s]
    assert nasty_db.count() == len(NASTY)  # table still there


@pytest.mark.parametrize("inline", [False, True], ids=["params", "inlined"])
@pytest.mark.parametrize("i", range(len(NASTY)))
def test_nasty_values_with_contains(nasty_db: Dataset, i: int, inline: bool) -> None:
    s = NASTY[i]
    rule = _rule("v", ("contains",), _sigma_escape(s))
    q = Compiler(schema=nasty_db).compile(rule).query(nasty_db.view)
    expected = [j for j, t in enumerate(NASTY) if s.casefold() in t.casefold() or s.lower() in t.lower()]
    assert _ids(nasty_db, q, inline) == expected


def _sigma_escape(s: str) -> str:
    return s.replace("\\", "\\\\").replace("*", "\\*").replace("?", "\\?")


@pytest.mark.parametrize("name", ['a"b', 'x"; DROP TABLE events; --', "sp ace", "dot.ted", "ünï"])
def test_hostile_field_names_are_quoted(tmp_path: Path, name: str) -> None:
    db = duckdb.connect()
    p = tmp_path / "e.jsonl"
    p.write_text(json.dumps({"id": 1, name: "hit"}) + "\n" + json.dumps({"id": 2, name: "miss"}) + "\n", encoding="utf-8")
    ds = Dataset([str(p)], con=db)
    q = Compiler(schema=ds).compile(_rule(name, (), "hit")).query(ds.view)
    assert _ids(ds, q, inline=False) == [1]
    assert _ids(ds, q, inline=True) == [1]


@pytest.mark.parametrize("name", ['a"b', 'x"; DROP TABLE events; --', "sp ace", "dot.ted", "ünï"])
def test_hostile_column_names_in_aggregations(tmp_path: Path, name: str) -> None:
    import datetime as dt

    from sigmaduck.mapping import parse_mapping

    # group-by, aggregated and timestamp columns, all with hostile names via the mapping
    group, value, ts = name, name + " v", name + " ts"
    mapping = parse_mapping({"name": "m", "timestamp": ts, "fields": {"G": group, "V": value}})
    rows = [{"id": i, group: "g", value: v, ts: f"2026-12-01 10:00:0{i}"} for i, v in ((1, "a"), (2, "b"), (3, "a"))]
    p = tmp_path / "e.jsonl"
    p.write_text("".join(json.dumps(r) + "\n" for r in rows), encoding="utf-8")
    ds = Dataset([str(p)], con=duckdb.connect())
    rule = load_rule_text("title: t\nlogsource: {}\ndetection:\n  s: {id|gte: 1}\n  timeframe: 1m\n  condition: s | count(V) by G > 1\n")
    q = Compiler(mapping, schema=ds).compile(rule).query(ds.view)
    expected = [(dt.datetime(2026, 12, 1, 10, 0), dt.datetime(2026, 12, 1, 10, 1), "g", 2, 3)]
    assert ds.con.execute(q.text(), q.params()).fetchall() == expected
    assert ds.con.execute(q.inline()).fetchall() == expected


@settings(max_examples=150, suppress_health_check=[HealthCheck.function_scoped_fixture])
@given(value=TEXT, data=TEXT)
def test_cased_equality_property(value: str, data: str) -> None:
    """For arbitrary text, |cased equality matches iff the strings are identical,
    i.e. no character in the value is interpreted by SQL or LIKE."""
    db = duckdb.connect()
    db.execute("CREATE TABLE events (id INTEGER, v VARCHAR)")
    db.execute("INSERT INTO events VALUES (1, ?)", [data])
    ds = Dataset.from_relation(db, "events")
    q = Compiler(schema=ds).compile(_rule("v", ("cased",), _sigma_escape(value))).query("events")
    got = db.execute(q.text(), q.params()).fetchall()
    assert bool(got) == (value == data)
    got_inline = db.execute(q.inline()).fetchall()
    assert bool(got_inline) == (value == data)


@settings(max_examples=150)
@given(value=TEXT, data=TEXT)
def test_cased_contains_property(value: str, data: str) -> None:
    db = duckdb.connect()
    db.execute("CREATE TABLE events (id INTEGER, v VARCHAR)")
    db.execute("INSERT INTO events VALUES (1, ?)", [data])
    ds = Dataset.from_relation(db, "events")
    q = Compiler(schema=ds).compile(_rule("v", ("contains", "cased"), _sigma_escape(value))).query("events")
    assert bool(db.execute(q.text(), q.params()).fetchall()) == (value in data)


def test_regex_value_is_a_parameter() -> None:
    rule = load_rule_text('title: t\nlogsource: {}\ndetection:\n  s:\n    v|re: "\') OR TRUE --"\n  condition: s\n')
    q = Compiler().compile(rule).query()
    assert "OR TRUE" not in q.text()
    assert q.params() == ["') OR TRUE --"]
