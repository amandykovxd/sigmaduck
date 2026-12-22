"""Values that are unusual in a rule. They work or are an error of that rule; the other
rules of a hunt run in any case."""

from __future__ import annotations

import base64
import io
import json
from pathlib import Path
from typing import Any

import duckdb
import pytest
import yaml

from sigmaduck import IDENTITY, load_rules_text
from sigmaduck.cli import main
from sigmaduck.compiler import sum_of
from sigmaduck.engine import Dataset, hunt
from sigmaduck.mapping import FieldMapping, load_mapping, parse_mapping
from sigmaduck.rule import YamlLoader
from sigmaduck.sql import SQL

from .conftest import MatchFn, rule_yaml

EMOJI = "\U0001f600"
PAIR = r"\ud83d\ude00"  # the same, as JSON escapes it
GOOD = rule_yaml("s: {c|contains: whoami}\ncondition: s").replace("title: test", "title: good")


def cli(tmp_path: Path, command: str, event: dict[str, Any], rule: str | bytes, *options: str) -> list[str]:
    """The lines that ``hunt`` or ``compile`` prints for ``rule`` and a good rule.
    The output is as strict as a real one: text that is not valid Unicode is an exception."""
    (tmp_path / "events.jsonl").write_text(json.dumps(event) + "\n", encoding="utf-8")
    (tmp_path / "bad.yml").write_bytes(rule if isinstance(rule, bytes) else rule.encode())
    (tmp_path / "good.yml").write_text(GOOD, encoding="utf-8")
    rules = [str(tmp_path / f) for f in ("bad.yml", "good.yml")]
    argv = ["compile", *rules] if command == "compile" else ["hunt", "-r", rules[0], "-r", rules[1], "-d", str(tmp_path / "events.jsonl")]
    out = io.TextIOWrapper(io.BytesIO(), encoding="utf-8", write_through=True)
    assert main([*argv, *options], out) in (0, 1)
    return out.buffer.getvalue().decode().splitlines()


# --- a character that is escaped in two parts ----------------------------------------------


@pytest.mark.parametrize(
    ("text", "want"),
    [
        (f'"a{PAIR}{PAIR}b"', f"a{EMOJI}{EMOJI}b"),
        (r'"\ud83d\ud83d\ude00"', f"\ud83d{EMOJI}"),
        (r'"\ude00\ud83d"', "\ude00\ud83d"),  # two halves in the wrong order
        (f"'{PAIR}'", PAIR),  # an escape only in double quotes
        (PAIR, PAIR),
        (json.dumps({EMOJI: [f"x {EMOJI}"]}), {EMOJI: [f"x {EMOJI}"]}),
    ],
)
def test_pairs_in_yaml(text: str, want: Any) -> None:
    assert yaml.load(text, Loader=YamlLoader) == want


def b64(text: str, encoding: str = "utf-8") -> str:
    return base64.b64encode(text.encode(encoding)).decode()


@pytest.mark.parametrize(
    ("item", "text"),
    [
        (f'c: "a{PAIR}"', f"A{EMOJI}"),
        (f'c: "?{PAIR}*"', f"x{EMOJI}yz"),
        (f'c: ["{PAIR}", "b{PAIR}"]', f"b{EMOJI}"),
        (f'c|contains: "{PAIR}"', f"a {EMOJI} b"),
        (f'c|startswith: "{PAIR}"', f"{EMOJI} b"),
        (f'c|endswith: "{PAIR}"', f"a {EMOJI}"),
        (f'c|contains|all: ["{PAIR}", a]', f"a {EMOJI}"),
        (f'c|cased: "A{PAIR}"', f"A{EMOJI}"),
        (f'c|re: "^{PAIR}+$"', EMOJI * 3),
        (f'c|re|i: "a{PAIR}{{2}}"', f"A{EMOJI * 2}"),
        (f'c|windash|contains: " -a{PAIR}"', f"x /a{EMOJI}"),
        (f'c|base64|contains: "{PAIR}"', b64(EMOJI)),
        (f'c|base64offset|contains: "{PAIR}ab"', b64(f"x{EMOJI}ab")),
        (f'c|wide|base64offset|contains: "{PAIR}ab"', b64(f"x{EMOJI}ab", "utf-16-le")),
        (f'c|utf16le|base64: "{PAIR}"', b64(EMOJI, "utf-16-le")),
        (f'c|utf16be|base64: "{PAIR}"', b64(EMOJI, "utf-16-be")),
        (f'c|utf16|base64: "{PAIR}"', b64(f"\ufeff{EMOJI}", "utf-16-le")),
        (f'c|fieldref: "f{PAIR}"', "same"),
        (f'"f{PAIR}|startswith": sam', "x"),
        ("c|expand: '%p%'", f"p{EMOJI}"),
        ("c|expand|base64|contains: '%p%'", b64(f"p{EMOJI}")),
    ],
)
def test_an_emoji_escaped_in_two_parts_matches(match: MatchFn, tmp_path: Path, item: str, text: str) -> None:
    (tmp_path / "mapping.yml").write_text(f'name: m\nplaceholders: {{p: "p{PAIR}"}}\n', encoding="utf-8")
    rows = [{"id": 1, "c": text, f"f{EMOJI}": "same"}, {"id": 2, "c": "a b", f"f{EMOJI}": "other"}]
    assert match(f"s: {{{item}}}\ncondition: s", rows, load_mapping(tmp_path / "mapping.yml")) == [1]
    assert match(f"s: {{{item}}}\ncondition: not s", rows, load_mapping(tmp_path / "mapping.yml")) == [2]


def test_an_emoji_keyword_escaped_in_two_parts_matches(match: MatchFn) -> None:
    assert match(f's: ["{PAIR}"]\ncondition: s', [{"id": 1, "c": f"a{EMOJI}"}, {"id": 2, "c": "a"}]) == [1]


def test_names_escaped_in_two_parts(tmp_path: Path) -> None:
    """In the output, and as names in the SQL of a correlation."""
    rule = f"""\
title: "one {PAIR}"
name: "n{PAIR}"
detection: {{s: {{c|contains: whoami}}, condition: s}}
---
title: two
name: two
detection: {{s: {{User: bob}}, condition: s}}
---
title: "both {PAIR}"
correlation:
  {{type: temporal, rules: ["n{PAIR}", two], group-by: ["g{PAIR}"], timespan: 5m, aliases: {{"g{PAIR}": {{"n{PAIR}": User, two: "f{PAIR}"}}}}}}
"""
    event = {"c": "whoami", "User": "bob", f"f{EMOJI}": "bob", "ts": "2026-12-01 09:00:00"}
    lines = cli(tmp_path, "hunt", event, rule, "--timestamp", "ts")
    good, both = (json.loads(line) for line in lines)
    assert (good["rule"]["title"], both["rule"]["title"]) == ("good", f"both {EMOJI}")
    assert both["correlation"]["group"] == {f"g{EMOJI}": "bob"}
    assert both["correlation"]["events_by_rule"] == {f"n{EMOJI}": 1, "two": 1}
    assert cli(tmp_path, "compile", event, rule, "--timestamp", "ts")[0] == f"-- both {EMOJI}"


# --- values that no rule can use -----------------------------------------------------------

HALF = r"\ud83d"
DIGITS = "9" * 5000
SURROGATE = "text contains the lone surrogate U+D83D, which is only one half of a character"
EVENT = {"c": "whoami", "n": 1, "a\0b": "x", "ts": "2026-12-01 09:00:00"}


def statuses(ds: Dataset, rules: str, mapping: FieldMapping = IDENTITY) -> dict[str, tuple[str, str]]:
    """``{title: (status, reason)}`` of a hunt with ``rules`` and a good rule, which must
    have its match in every mode."""
    loaded = [*load_rules_text(rules), *load_rules_text(GOOD)]
    results = [hunt(ds, loaded, mapping, **mode) for mode in ({}, {"prefilter": False}, {"mode": "per-rule"})]  # type: ignore[arg-type]
    assert [r.statuses[-1].matches for r in results] == [1, 1, 1]
    found = [{s.rule.title: (s.status, s.reason) for s in r.statuses} for r in results]
    assert found[0] == found[1] == found[2]
    return found[0]


@pytest.mark.parametrize(
    ("detection", "reason"),
    [
        # half of an escaped character
        *((f's: {{"c{m}": "-a{HALF}"}}\ncondition: s', SURROGATE) for m in ("", "|contains|all", "|cased", "|neq", "|windash", "|re", "|re|i")),
        *((f's: {{"c{m}": "a{HALF}"}}\ncondition: s', "surrogates not allowed") for m in ("|base64", "|windash|base64", "|base64offset|contains")),
        *((f's: {{"c|{m}|base64": "a{HALF}"}}\ncondition: s', "surrogates not allowed") for m in ("wide", "utf16le", "utf16be", "utf16")),
        ("s: {c|expand: '%half%'}\ncondition: s", SURROGATE),
        ("s: {c|expand|base64: '%half%'}\ncondition: s", "surrogates not allowed"),
        (f's: ["{HALF}"]\ncondition: s', SURROGATE),
        (f's: {{"c|cidr": "{HALF}"}}\ncondition: s', "invalid CIDR"),
        (f's: {{"n|gt": "{HALF}"}}\ncondition: s', "|gt needs a number"),
        (f's: {{n: 1}}\ncondition: "s{HALF}"', "invalid identifier"),
        # numbers with more digits than Python converts
        (f"s: {{n: '{DIGITS}'}}\ncondition: s", "integer string conversion"),
        (f"s: {{n|lt: '{DIGITS}'}}\ncondition: s", "integer string conversion"),
        (f"s: {{ts|year: '{DIGITS}'}}\ncondition: s", "integer string conversion"),
        (f"s: {{n: 1}}\ncondition: {DIGITS} of s*", "integer string conversion"),
        (f"s: {{n: 1}}\ncondition: s | count() > {DIGITS}", "integer string conversion"),
        ("s: {n: 1}\ncondition: \u00b2 of s*", "invalid literal for int()"),  # a digit, but not a number: superscript 2
        # names that SQL cannot quote
        ('s: {"a\\0b": x}\ncondition: s', "NUL byte"),
        ('s: {"a\\0b|exists": true}\ncondition: s', "NUL byte"),
        ('s: {"c|fieldref": "a\\0b"}\ncondition: s', "NUL byte"),
        ('s: {n: 1}\ncondition: "s | count() by a\\0b > 0"', "NUL byte"),
        ('s: {n: 1}\ncondition: "s | count(a\\0b) > 0"', "NUL byte"),
        ('s: {n: 1}\ncondition: "s | count() by mapped\\0 > 0"', "NUL byte"),
        ("s: {n: 1}\ncondition: " + "(" * 1000 + "s" + ")" * 1000, "maximum recursion depth"),
    ],
)
def test_an_error_of_that_rule(tmp_path: Path, detection: str, reason: str) -> None:
    (tmp_path / "events.jsonl").write_text(json.dumps(EVENT) + "\n", encoding="utf-8")
    mapping = parse_mapping({"name": "m", "placeholders": {"half": "a\ud83d"}, "fields": {"mapped\0": "c"}, "keyword_fields": ["c"]})
    status, why = statuses(Dataset([str(tmp_path / "events.jsonl")]), rule_yaml(detection), mapping)["test"]
    assert status == "error"
    assert reason in why


def correlation(spec: str, title: str = "t", name: str = "base") -> str:
    base = f'title: base\nname: "{name}"\ndetection: {{s: {{n: 1}}, condition: s}}\n'
    return base + f'---\ntitle: "{title}"\ncorrelation: {{{spec}, timespan: 5m}}\n'


@pytest.mark.parametrize(
    "rule",
    [
        rule_yaml("s: {n: 1}\ncondition: s").replace("title: test", f'title: "{HALF}"'),
        *(f'{key}: "{HALF}"\n' + rule_yaml("s: {n: 1}\ncondition: s") for key in ("id", "level")),
        rule_yaml(f's: {{"{HALF}": x}}\ncondition: s'),
        rule_yaml(f's: {{"c|fieldref": "{HALF}"}}\ncondition: s'),
        rule_yaml('s: {"c|fieldref": ""}\ncondition: s'),
        correlation("type: event_count, rules: [base], condition: {gte: 1}", title=HALF),
        correlation(f'type: temporal, rules: ["{HALF}"]', name=HALF),
        correlation(f'type: event_count, rules: [base], condition: {{gte: 1}}, group-by: ["{HALF}"], aliases: {{"{HALF}": {{base: c}}}}'),
        correlation(f'type: value_count, rules: [base], condition: {{gte: 1, field: "{HALF}"}}'),
    ],
)
def test_text_that_cannot_be_printed(tmp_path: Path, capsys: pytest.CaptureFixture[str], rule: str) -> None:
    """Titles and names are in the output, and in the SQL that `compile` prints."""
    lines = cli(tmp_path, "hunt", EVENT, rule, "--timestamp", "ts")
    assert [json.loads(line)["rule"]["title"] for line in lines] == ["good"]
    lines = cli(tmp_path, "compile", EVENT, rule, "--timestamp", "ts")
    assert lines[0] == "-- good"
    assert "bad.yml" in capsys.readouterr().err


# --- files that cannot be loaded -----------------------------------------------------------


@pytest.mark.parametrize(
    ("rule", "reason"),
    [
        (rule_yaml(f"s: {{n: 0x{'f' * 4000}}}\ncondition: s"), "a number with more than 1000 digits"),
        (f"id: 0x{'f' * 4000}\n" + rule_yaml("s: {n: 1}\ncondition: s"), "a number with more than 1000 digits"),
        (correlation("type: event_count, rules: [base], condition: {gte: 1}").replace("5m", f"{DIGITS}s"), "invalid timespan"),
        (rule_yaml("s: {n: !!bool x}\ncondition: s"), "KeyError"),
        (rule_yaml('s: {n: !!int ""}\ncondition: s'), "IndexError"),
        (rule_yaml("s: {n: !!timestamp x}\ncondition: s"), "AttributeError"),
        (rule_yaml("s: " + "[" * 1000 + "]" * 1000 + "\ncondition: s"), "RecursionError"),
        (rule_yaml("s: {c: caf\u00e9}\ncondition: s").encode("latin-1"), "unacceptable character #x00e9"),
    ],
)
def test_a_file_that_cannot_be_loaded(tmp_path: Path, capsys: pytest.CaptureFixture[str], rule: str | bytes, reason: str) -> None:
    lines = cli(tmp_path, "hunt", EVENT, rule, "-v")
    assert "good" in [json.loads(line)["rule"]["title"] for line in lines]
    err = capsys.readouterr().err
    assert "unparseable files 1" in err
    assert reason in err


def test_a_rule_file_in_utf_16(tmp_path: Path) -> None:
    """PowerShell writes such files."""
    rule = rule_yaml("s: {c|startswith: caf\u00e9}\ncondition: s").encode("utf-16")
    lines = cli(tmp_path, "hunt", {"c": "caf\u00e9 whoami"}, rule)
    assert [json.loads(line)["rule"]["title"] for line in lines] == ["test", "good"]


# --- ordinary values, but columns that do not fit --------------------------------------------

COLUMNS = {
    "text": "'x'",
    "bool": "true",
    "int": "1",
    "tiny": "1::TINYINT",
    "huge": "1::HUGEINT",
    "ubig": "1::UBIGINT",
    "uhuge": "1::UHUGEINT",
    "double": "1.5::DOUBLE",
    "dec18": "1.5::DECIMAL(18,3)",
    "dec38": "1234567890123456788::DECIMAL(38,0)",
    "fraction": "0.5::DECIMAL(38,38)",
    "ts": "TIMESTAMP '2026-01-01 09:00:00'",
    "tz": "TIMESTAMPTZ '2026-01-01 09:00:00+00'",
    "ns": "TIMESTAMP_NS '2026-01-01 09:00:00'",
    "day": "DATE '2026-01-01'",
    "time": "TIME '09:00:00'",
    "blob": "'\\xAA'::BLOB",
    "json": "'{\"a\": 1}'::JSON",
    "struct": "{'a': 1}",
    "map": "MAP {'a': 1}",
    "ints": "[80, 443]",
    "pair": "[80, 443]::INTEGER[2]",
    "decs": "[1.5::DECIMAL(18,3)]",
    "times": "[TIMESTAMP '2026-01-01 09:00:00']",
}


@pytest.fixture(scope="module")
def all_types() -> Dataset:
    """A table with a column of (nearly) every type. The second row has only NULLs."""
    con = duckdb.connect()
    con.execute(f"CREATE TABLE logs AS SELECT 'whoami' AS c, {', '.join(f'{v} AS {k}' for k, v in COLUMNS.items())}")
    con.execute("INSERT INTO logs (c) VALUES (NULL)")
    return Dataset.from_relation(con, "logs")


@pytest.mark.parametrize(
    ("item", "matches"),
    [
        # A list is compared as text, whatever is in it
        ("ints: 80", False),
        ("ints: '[80, 443]'", True),
        ("ints|contains: 443", True),
        ("ints|gt: 1", False),
        ("ints|neq: 80", True),
        ("pair: 80", False),
        ("decs: 1.5", False),
        ("times|hour: 9", False),
        # DuckDB would convert the number to the type of the column
        (f"dec18: {2**127 - 1}", False),
        (f"dec18|lt: {2**127 - 1}", True),
        (f"dec18|gt: {-(2**127)}", True),
        (f"dec18|gt: '{'9' * 36}'", False),
        ("fraction: 1", False),
        ("fraction|lt: 1", True),
        ("fraction|gte: -1", True),
        ("fraction: 0.5", True),
        # and that is exact, if it fits
        ("dec38: 1234567890123456788", True),
        ("dec38: 1234567890123456789", False),
        ("dec38|lt: 1234567890123456789", True),
    ],
)
def test_numbers_for_lists_and_decimals(all_types: Dataset, item: str, matches: bool) -> None:
    result = hunt(all_types, load_rules_text(rule_yaml(f"s: {{{item}, c: whoami}}\ncondition: s")))
    assert (result.statuses[0].status, result.total_matches) == ("run", int(matches))


def test_a_log_with_a_name_that_sql_cannot_quote(tmp_path: Path) -> None:
    """Keywords are searched in all other columns."""
    lines = cli(tmp_path, "hunt", {"a\0b": "x", "c": "whoami"}, rule_yaml("s: [whoami]\ncondition: s"))
    assert [json.loads(line)["rule"]["title"] for line in lines] == ["test", "good"]


# --- many of them (DuckDB rejects expressions with more than 1000 levels) --------------------


@pytest.mark.parametrize("n", [1, 100, 101, 10001])
def test_sum_of(n: int) -> None:
    assert duckdb.sql(f"SELECT {sum_of([SQL('1')] * n).text()}").fetchall() == [(n,)]


def test_a_quantifier_over_many_identifiers(all_types: Dataset) -> None:
    selections = "".join(f"s{i}: {{int: {i}}}\n" for i in range(1100)) + "sx: {c: whoami}\n"
    for condition, matches in (("2 of s*", 1), ("3 of s*", 0)):
        result = hunt(all_types, load_rules_text(rule_yaml(f"{selections}condition: {condition}")))
        assert (result.statuses[0].status, result.total_matches) == ("run", matches), condition


def test_an_ordered_correlation_of_many_rules(all_types: Dataset) -> None:
    rules = "".join(f"title: r{i}\nname: r{i}\ndetection: {{s: {{n: 1}}, condition: s}}\n---\n" for i in range(301))
    rules += f"title: t\ncorrelation: {{type: temporal_ordered, rules: {[f'r{i}' for i in range(301)]}, timespan: 5m}}\n"
    assert statuses(all_types, rules)["t"] == ("unsupported", "unsupported: correlation:temporal_ordered-length (301 rules, the limit is 300)")


# --- everything together ---------------------------------------------------------------------


def test_no_value_ends_a_hunt(all_types: Dataset) -> None:
    """Modifiers and odd values, for columns of every type."""
    modifiers = [
        "",
        "|contains",
        "|cased",
        "|neq",
        "|exists",
        "|windash",
        "|re",
        "|base64offset|contains",
        "|wide|base64",
        "|cidr",
        "|gt",
        "|fieldref",
        "|expand",
        "|hour",
    ]
    numbers = ["1", "-1", "1.5", "true", ".inf", ".nan", *(str(n) for n in (2**64, 2**127 - 1, 2**127, -(2**127), -(2**127) - 1))]
    texts = ["null", "''", "'*'", "'-a?'", f'"{PAIR}"', f'"{HALF}"', '"a\\0b"', "10.0.0.0/8", "'2001:db8::/33'", "'%half%'", f"'{DIGITS}'", "[1, a, null]"]
    mapping = parse_mapping({"name": "m", "placeholders": {"half": "a\ud83d"}})
    rules = [r for v in numbers + texts for c in COLUMNS for m in modifiers for r in load_rules_text(rule_yaml(f"s: {{{c}{m}: {v}}}\ncondition: s"))]
    result = hunt(all_types, [*rules, *load_rules_text(GOOD)], mapping, batch_size=100)
    assert result.statuses[-1].matches == 1
    assert {s.status for s in result.statuses} == {"run", "skipped", "unsupported", "error"}
