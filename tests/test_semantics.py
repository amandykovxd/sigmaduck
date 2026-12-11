"""End-to-end matching semantics: compile a rule, run it in DuckDB, check which rows match."""

from __future__ import annotations

import base64

import pytest

from sigmaduck.errors import RuleParseError, UnsupportedFeature
from sigmaduck.mapping import parse_mapping

ROWS = [
    {"id": 1, "Image": "C:\\Windows\\System32\\cmd.exe", "CommandLine": "cmd.exe /c whoami", "User": "CORP\\alice", "Pid": 100},
    {"id": 2, "Image": "C:\\WINDOWS\\SYSTEM32\\CMD.EXE", "CommandLine": "CMD.EXE /C WHOAMI", "User": "corp\\bob", "Pid": 200},
    {"id": 3, "Image": "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe", "CommandLine": "powershell -enc AAAA", "User": None, "Pid": 300},
    {"id": 4, "Image": "C:\\Tools\\100%_sure.exe", "CommandLine": "100%_sure.exe --run", "User": "CORP\\alice", "Pid": 400},
    {"id": 5, "Image": "C:\\Tools\\100xxsure.exe", "CommandLine": "100xxsure.exe", "User": "", "Pid": 500},
    {"id": 6, "CommandLine": "no image field here"},
]


def test_plain_equality_is_case_insensitive(match) -> None:
    assert match("sel:\n  Image: 'C:\\Windows\\System32\\cmd.exe'\ncondition: sel", ROWS) == [1, 2]


def test_cased_modifier(match) -> None:
    assert match("sel:\n  Image|cased: 'C:\\Windows\\System32\\cmd.exe'\ncondition: sel", ROWS) == [1]
    assert match("sel:\n  Image|endswith|cased: 'CMD.EXE'\ncondition: sel", ROWS) == [2]


def test_contains_startswith_endswith(match) -> None:
    assert match("sel:\n  CommandLine|contains: 'WhoAmI'\ncondition: sel", ROWS) == [1, 2]
    assert match("sel:\n  CommandLine|startswith: 'powershell'\ncondition: sel", ROWS) == [3]
    assert match("sel:\n  Image|endswith: '\\cmd.exe'\ncondition: sel", ROWS) == [1, 2]


def test_like_metacharacters_in_values_are_literal(match) -> None:
    # '%' and '_' must not act as SQL wildcards: row 5 ('100xxsure') must not match.
    assert match("sel:\n  Image|endswith: '100%_sure.exe'\ncondition: sel", ROWS) == [4]
    assert match("sel:\n  CommandLine: '100%_sure.exe --run'\ncondition: sel", ROWS) == [4]


def test_sigma_wildcards(match) -> None:
    assert match("sel:\n  Image: '*\\cmd.e?e'\ncondition: sel", ROWS) == [1, 2]
    assert match("sel:\n  Image: 'C:\\Tools\\100??sure.exe'\ncondition: sel", ROWS) == [4, 5]
    rows = [{"id": 1, "v": "a*b"}, {"id": 2, "v": "axxb"}, {"id": 3, "v": "a?b"}]
    assert match("sel:\n  v: 'a\\*b'\ncondition: sel", rows, key="id") == [1]  # escaped *
    assert match("sel:\n  v: 'a\\?b'\ncondition: sel", rows) == [3]
    assert match("sel:\n  v: 'a*b'\ncondition: sel", rows) == [1, 2, 3]


def test_backslash_escaping(match) -> None:
    rows = [{"id": 1, "v": "a\\b"}, {"id": 2, "v": "a\\\\b"}, {"id": 3, "v": "a\\xyz"}]
    assert match("sel:\n  v: 'a\\b'\ncondition: sel", rows) == [1]
    assert match("sel:\n  v: 'a\\\\b'\ncondition: sel", rows) == [1]  # \\ -> single backslash
    assert match("sel:\n  v: 'a\\\\\\\\b'\ncondition: sel", rows) == [2]  # \\\\ -> two backslashes
    assert match("sel:\n  v: 'a\\\\*'\ncondition: sel", rows) == [1, 2, 3]  # backslash then wildcard


def test_unicode_case_folding(match) -> None:
    rows = [{"id": 1, "v": "ÄRGER.exe"}, {"id": 2, "v": "ärger.exe"}, {"id": 3, "v": "arger.exe"}]
    assert match("sel:\n  v: 'ärger.EXE'\ncondition: sel", rows) == [1, 2]


def test_list_is_or_and_all_is_and(match) -> None:
    assert match("sel:\n  CommandLine|contains: ['whoami', '-enc']\ncondition: sel", ROWS) == [1, 2, 3]
    assert match("sel:\n  CommandLine|contains|all: ['cmd', 'whoami']\ncondition: sel", ROWS) == [1, 2]
    assert match("sel:\n  CommandLine|contains|all: ['cmd', '-enc']\ncondition: sel", ROWS) == []


def test_map_is_and_list_of_maps_is_or(match) -> None:
    assert match("sel:\n  Image|endswith: 'cmd.exe'\n  User: 'CORP\\alice'\ncondition: sel", ROWS) == [1]
    assert match("sel:\n  - Image|endswith: 'cmd.exe'\n  - User: 'CORP\\alice'\ncondition: sel", ROWS) == [1, 2, 4]


def test_not_matches_missing_and_null_fields(match) -> None:
    # Row 3 has User=None and row 6 has no User key at all: "not filter" must keep them.
    assert match("sel:\n  CommandLine|contains: ''\nfilter:\n  User|startswith: 'CORP'\ncondition: sel and not filter", ROWS) == [3, 5, 6]


def test_null_and_empty_values(match) -> None:
    assert match("sel:\n  User: null\ncondition: sel", ROWS) == [3, 6]
    assert match("sel:\n  User: ''\ncondition: sel", ROWS) == [5]
    assert match("sel:\n  User: [null, '']\ncondition: sel", ROWS) == [3, 5, 6]


def test_exists(match) -> None:
    assert match("sel:\n  Image|exists: true\ncondition: sel", ROWS) == [1, 2, 3, 4, 5]
    assert match("sel:\n  Image|exists: false\ncondition: sel", ROWS) == [6]
    # a column that is not in the data at all
    assert match("sel:\n  Nope|exists: false\ncondition: sel", ROWS) == [1, 2, 3, 4, 5, 6]
    assert match("sel:\n  Nope|exists: true\ncondition: sel", ROWS) == []
    with pytest.raises(RuleParseError):
        match("sel:\n  Image|exists: 'yes'\ncondition: sel", ROWS)


def test_missing_column_never_matches_but_negation_does(match) -> None:
    assert match("sel:\n  Nope: 'x'\ncondition: sel", ROWS) == []
    assert match("sel:\n  Nope: 'x'\ncondition: not sel", ROWS) == [1, 2, 3, 4, 5, 6]


def test_numbers(match) -> None:
    assert match("sel:\n  Pid: 200\ncondition: sel", ROWS) == [2]
    assert match("sel:\n  Pid: '200'\ncondition: sel", ROWS) == [2]  # quoted number vs integer column
    assert match("sel:\n  Pid|gt: 200\ncondition: sel", ROWS) == [3, 4, 5]
    assert match("sel:\n  Pid|gte: 200\ncondition: sel", ROWS) == [2, 3, 4, 5]
    assert match("sel:\n  Pid|lt: 200\ncondition: sel", ROWS) == [1]
    assert match("sel:\n  Pid|lte: '200'\ncondition: sel", ROWS) == [1, 2]
    assert match("sel:\n  Pid|startswith: '3'\ncondition: sel", ROWS) == [3]  # string op on an int column
    rows = [{"id": 1, "n": "15"}, {"id": 2, "n": "9"}, {"id": 3, "n": "abc"}]
    assert match("sel:\n  n|gt: 10\ncondition: sel", rows) == [1]  # numeric, not lexicographic; 'abc' ignored
    with pytest.raises(RuleParseError):
        match("sel:\n  Pid|gt: 'ten'\ncondition: sel", ROWS)


def test_neq(match) -> None:
    assert match("sel:\n  Pid|neq: 200\ncondition: sel", ROWS) == [1, 3, 4, 5, 6]


def test_booleans(match) -> None:
    rows = [{"id": 1, "b": True, "s": "true"}, {"id": 2, "b": False, "s": "False"}]
    assert match("sel:\n  b: true\ncondition: sel", rows) == [1]
    assert match("sel:\n  s: false\ncondition: sel", rows) == [2]


def test_regex_is_case_sensitive_by_default(match) -> None:
    assert match("sel:\n  CommandLine|re: 'whoami$'\ncondition: sel", ROWS) == [1]
    assert match("sel:\n  CommandLine|re|i: 'whoami$'\ncondition: sel", ROWS) == [1, 2]


def test_regex_is_unanchored_and_flags(match) -> None:
    rows = [{"id": 1, "v": "line1\nline2"}, {"id": 2, "v": "xline2"}]
    assert match("sel:\n  v|re: 'line2'\ncondition: sel", rows) == [1, 2]
    assert match("sel:\n  v|re: '^line2'\ncondition: sel", rows) == []
    assert match("sel:\n  v|re|m: '^line2'\ncondition: sel", rows) == [1]
    assert match("sel:\n  v|re: 'line1.line2'\ncondition: sel", rows) == []
    assert match("sel:\n  v|re|s: 'line1.line2'\ncondition: sel", rows) == [1]


def test_regex_flag_without_re_is_an_error(match) -> None:
    with pytest.raises(RuleParseError):
        match("sel:\n  v|i: 'x'\ncondition: sel", [{"id": 1, "v": "x"}])


def test_windash(match) -> None:
    rows = [
        {"id": 1, "c": "powershell -enc AAA"},
        {"id": 2, "c": "powershell /enc AAA"},
        {"id": 3, "c": "powershell \u2013enc AAA"},  # en dash
        {"id": 4, "c": "powershell \u2014enc AAA"},  # em dash
        {"id": 5, "c": "powershell \u2015enc AAA"},  # horizontal bar
        {"id": 6, "c": "powershell enc AAA"},
        {"id": 7, "c": "powershell --enc AAA"},
    ]
    assert match("sel:\n  c|windash|contains: ' -enc '\ncondition: sel", rows) == [1, 2, 3, 4, 5]
    assert match("sel:\n  c|contains|windash: ' -enc '\ncondition: sel", rows) == [1, 2, 3, 4, 5]


def test_base64offset_contains(match) -> None:
    secret = b"Invoke-Mimikatz"
    rows = [{"id": i, "c": "powershell -e " + base64.b64encode(b"x" * i + secret + b" -DumpCreds").decode()} for i in range(1, 7)]
    rows.append({"id": 99, "c": "powershell -e " + base64.b64encode(b"Invoke-Other").decode()})
    assert match("sel:\n  c|base64offset|contains: 'Invoke-Mimikatz'\ncondition: sel", rows) == [1, 2, 3, 4, 5, 6]


def test_utf16_base64offset(match) -> None:
    payload = "IEX (New-Object Net.WebClient)".encode("utf-16-le")
    rows = [{"id": i, "c": base64.b64encode(b"A" * i * 2 + payload).decode()} for i in range(3)]
    rows.append({"id": 9, "c": base64.b64encode(b"IEX (New-Object Net.WebClient)").decode()})  # utf-8: no match
    assert match("sel:\n  c|wide|base64offset|contains: 'IEX (New-Object Net.WebClient)'\ncondition: sel", rows) == [0, 1, 2]


def test_base64_exact(match) -> None:
    rows = [{"id": 1, "c": base64.b64encode(b"whoami").decode()}, {"id": 2, "c": base64.b64encode(b"WHOAMI").decode()}]
    assert match("sel:\n  c|base64: 'whoami'\ncondition: sel", rows) == [1]


def test_encoding_without_base64_is_unsupported(match) -> None:
    with pytest.raises(UnsupportedFeature):
        match("sel:\n  c|wide: 'x'\ncondition: sel", [{"id": 1, "c": "x"}])


def test_cidr_ipv4_and_ipv6(match) -> None:
    rows = [
        {"id": 1, "ip": "10.1.2.3"},
        {"id": 2, "ip": "100.1.2.3"},
        {"id": 3, "ip": "172.31.255.255"},
        {"id": 4, "ip": "172.32.0.1"},
        {"id": 5, "ip": "fe80::1"},
        {"id": 6, "ip": "FE80:0000:0000:0000:0000:0000:0000:0001"},
        {"id": 7, "ip": "fec0::1"},
        {"id": 8, "ip": "::1"},
        {"id": 9, "ip": "0:0:0:0:0:0:0:1"},
        {"id": 10, "ip": "not an ip"},
    ]
    assert match("sel:\n  ip|cidr: ['10.0.0.0/8', '172.16.0.0/12']\ncondition: sel", rows) == [1, 3]
    assert match("sel:\n  ip|cidr: 'fe80::/10'\ncondition: sel", rows) == [5, 6]
    assert match("sel:\n  ip|cidr: '::1/128'\ncondition: sel", rows) == [8, 9]
    assert match("sel:\n  ip|cidr: ['10.0.0.0/8', '::1/128']\ncondition: not sel", rows) == [2, 3, 4, 5, 6, 7, 10]
    with pytest.raises(RuleParseError):
        match("sel:\n  ip|cidr: '10.0.0.0/33'\ncondition: sel", rows)


def test_fieldref(match) -> None:
    rows = [
        {"id": 1, "a": "C:\\x\\Foo.exe", "b": "c:\\x\\foo.exe"},
        {"id": 2, "a": "C:\\x\\Foo.exe", "b": "Foo.exe"},
        {"id": 3, "a": "bar", "b": None},
    ]
    assert match("sel:\n  a|fieldref: b\ncondition: sel", rows) == [1]
    assert match("sel:\n  a|fieldref|endswith: b\ncondition: sel", rows) == [1, 2]
    assert match("sel:\n  a|fieldref|contains: b\ncondition: not sel", rows) == [3]
    assert match("sel:\n  a|fieldref|cased: b\ncondition: sel", rows) == []
    assert match("sel:\n  a|fieldref: nope\ncondition: sel", rows) == []


def test_time_modifiers(match) -> None:
    rows = [{"id": 1, "t": "2026-01-02 03:04:05"}, {"id": 2, "t": "2025-12-31 23:59:59"}, {"id": 3, "t": "garbage"}]
    assert match("sel:\n  t|hour: 3\ncondition: sel", rows) == [1]
    assert match("sel:\n  t|year: 2025\ncondition: sel", rows) == [2]
    assert match("sel:\n  t|month: 12\ncondition: sel", rows) == [2]
    assert match("sel:\n  t|minute: 4\ncondition: sel", rows) == [1]


def test_expand_needs_placeholder_values(match) -> None:
    rows = [{"id": 1, "u": "Administrator"}, {"id": 2, "u": "adm_carol"}, {"id": 3, "u": "carol"}]
    with pytest.raises(UnsupportedFeature):
        match("sel:\n  u|expand: '%Admins%'\ncondition: sel", rows)
    mapping = parse_mapping({"placeholders": {"Admins": ["Administrator", "adm_*"]}})
    assert match("sel:\n  u|expand: '%Admins%'\ncondition: sel", rows, mapping=mapping) == [1, 2]


def test_unknown_modifier(match) -> None:
    with pytest.raises(UnsupportedFeature) as e:
        match("sel:\n  Image|bogus: 'x'\ncondition: sel", ROWS)
    assert e.value.feature == "modifier:bogus"


def test_keywords_search_all_string_columns(match) -> None:
    assert match("keywords:\n  - 'whoami'\n  - 'no image'\ncondition: keywords", ROWS) == [1, 2, 6]
    assert match("keywords:\n  '|all':\n    - 'cmd'\n    - 'whoami'\ncondition: keywords", ROWS) == [1, 2]


def test_keywords_with_configured_columns(match) -> None:
    mapping = parse_mapping({"keyword_fields": ["Image"]})
    assert match("keywords:\n  - 'whoami'\ncondition: keywords", ROWS, mapping=mapping) == []
    assert match("keywords:\n  - 'cmd'\ncondition: keywords", ROWS, mapping=mapping) == [1, 2]


def test_condition_quantifiers(match) -> None:
    det = """
sel_a:
  Image|endswith: 'cmd.exe'
sel_b:
  User|startswith: 'corp'
sel_c:
  CommandLine|contains: 'whoami'
"""
    assert match(det + "condition: 1 of sel_*", ROWS) == [1, 2, 4]
    assert match(det + "condition: all of sel_*", ROWS) == [1, 2]
    assert match(det + "condition: all of them", ROWS) == [1, 2]
    assert match(det + "condition: 1 of them and not sel_c", ROWS) == [4]
    assert match(det + "condition: 2 of sel_*", ROWS) == [1, 2]


def test_condition_list_is_or(match) -> None:
    det = "a:\n  Pid: 100\nb:\n  Pid: 300\ncondition:\n  - a\n  - b"
    assert match(det, ROWS) == [1, 3]


def test_json_typed_columns(match) -> None:
    # DuckDB's read_json types a key as JSON when records disagree on its type.
    rows = [{"id": 1, "v": 4688}, {"id": 2, "v": "4688"}, {"id": 3, "v": {"x": 1}}, {"id": 4, "v": "C:\\a\\b.exe"}]
    assert match("sel:\n  v: 4688\ncondition: sel", rows) == [1, 2]
    assert match("sel:\n  v|endswith: '\\b.exe'\ncondition: sel", rows) == [4]


def test_keyword_regex(match) -> None:
    assert match("keywords:\n  '|re': '\\bWHOAMI\\b'\ncondition: keywords", ROWS) == [2]
    assert match("keywords:\n  '|re|i': '\\bwhoami\\b'\ncondition: keywords", ROWS) == [1, 2]
