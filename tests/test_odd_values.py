"""Values that are unusual in a rule. They work or are an error of that rule; the other
rules of a hunt run in any case."""

from __future__ import annotations

import base64
import io
import json
from pathlib import Path
from typing import Any

import pytest
import yaml

from sigmaduck.cli import main
from sigmaduck.mapping import load_mapping
from sigmaduck.rule import YamlLoader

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
