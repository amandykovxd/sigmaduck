from __future__ import annotations

from pathlib import Path

import pytest

from sigmaduck import Compiler, LogSourceNotMapped, MappingError, load_mapping, load_rule_text
from sigmaduck.mapping import IDENTITY, builtin_mappings, parse_mapping
from sigmaduck.rule import LogSource

from .conftest import rule_yaml

WIN_ROWS = [
    {"id": 1, "Channel": "Microsoft-Windows-Sysmon/Operational", "EventID": 1, "Image": "C:\\x\\certutil.exe", "CommandLine": "certutil -urlcache"},
    {"id": 2, "Channel": "Security", "EventID": 4688, "NewProcessName": "C:\\x\\certutil.exe", "CommandLine": "certutil -urlcache"},
    {"id": 3, "Channel": "Security", "EventID": 4688, "Image": "C:\\x\\certutil.exe", "CommandLine": "certutil -urlcache"},
    {"id": 4, "Channel": "Application", "EventID": 1, "Image": "C:\\x\\certutil.exe", "CommandLine": "certutil -urlcache"},
    {"id": 5, "Channel": "Microsoft-Windows-Sysmon/Operational", "EventID": 3, "Image": "C:\\x\\certutil.exe", "CommandLine": "certutil -urlcache"},
]
DET = "sel:\n  Image|endswith: '\\certutil.exe'\n  CommandLine|contains: urlcache\ncondition: sel"


def test_windows_mapping_selects_logsource_and_renames(match) -> None:
    win = load_mapping("windows")
    # 1: Sysmon EID 1; 2: Security 4688 via NewProcessName. 3 has the Sysmon field name
    # on a 4688 event, 4 is the wrong channel, 5 the wrong Sysmon event id.
    assert match(DET, WIN_ROWS, mapping=win, logsource="{category: process_creation, product: windows}") == [1, 2]


def test_identity_mapping_ignores_logsource(match) -> None:
    assert match(DET, WIN_ROWS, logsource="{category: process_creation, product: windows}") == [1, 3, 4, 5]


def test_unmatched_logsource_is_skipped() -> None:
    rule = load_rule_text(rule_yaml("s:\n  a: 1\ncondition: s", "{product: linux, category: process_creation}"))
    with pytest.raises(LogSourceNotMapped):
        Compiler(load_mapping("windows")).compile(rule)


def test_fallback_logsource_only_when_nothing_else_matches() -> None:
    m = parse_mapping(
        {
            "logsources": [
                {"name": "specific", "product": "windows", "service": "security", "conditions": {"Channel": "Security"}},
                {"name": "any", "product": "windows", "fallback": True},
            ]
        }
    )
    assert [s.name for s in m.sources_for(LogSource(product="windows", service="security"))] == ["specific"]
    assert [s.name for s in m.sources_for(LogSource(product="windows"))] == ["any"]
    assert m.sources_for(LogSource(product="linux")) == []


def test_logsource_matching_is_case_insensitive() -> None:
    m = parse_mapping({"logsources": [{"product": "Windows", "category": "Process_Creation"}]})
    assert len(m.sources_for(LogSource(product="windows", category="process_creation"))) == 1


def test_global_and_per_source_field_mapping() -> None:
    m = parse_mapping(
        {
            "fields": {"CommandLine": "process.command_line", "Image": ["process", "executable"]},
            "logsources": [{"product": "windows", "fields": {"Image": "proc_path"}}],
        }
    )
    src = m.sources_for(LogSource(product="windows"))[0]
    assert m.column_for(src, "Image") == ("proc_path",)
    assert m.column_for(src, "CommandLine") == ("process.command_line",)
    assert m.column_for(src, "Other") == ("Other",)
    rule = load_rule_text(rule_yaml("s:\n  Image: x\n  CommandLine: y\ncondition: s", "{product: windows}"))
    sql = Compiler(m).compile(rule).where.inline()
    assert '"proc_path"' in sql and '"process.command_line"' in sql


def test_struct_path_mapping(match) -> None:
    m = parse_mapping({"fields": {"Image": ["process", "executable"]}})
    rows = [{"id": 1, "process": {"executable": "C:\\a\\cmd.exe"}}, {"id": 2, "process": {"executable": "C:\\a\\x.exe"}}]
    assert match("s:\n  Image|endswith: cmd.exe\ncondition: s", rows, mapping=m) == [1]
    # a struct field that does not exist is a missing column, not an error
    m2 = parse_mapping({"fields": {"Image": ["process", "nope"]}})
    assert match("s:\n  Image|endswith: cmd.exe\ncondition: not s", rows, mapping=m2) == [1, 2]


def test_unmapped_fields_error_mode() -> None:
    m = parse_mapping({"unmapped_fields": "error", "fields": {"A": "a"}})
    rule = load_rule_text(rule_yaml("s:\n  B: 1\ncondition: s"))
    with pytest.raises(MappingError):
        Compiler(m).compile(rule)


@pytest.mark.parametrize(
    "doc",
    [
        [],
        {"bogus": 1},
        {"unmapped_fields": "maybe"},
        {"unmatched_logsource": "drop"},
        {"logsources": {}},
        {"logsources": ["x"]},
        {"logsources": [{"weird": 1}]},
        {"logsources": [{"conditions": ["a"]}]},
        {"logsources": [{"conditions": {}}]},
        {"fields": ["a"]},
        {"fields": {"a": 1}},
        {"fields": {"a": []}},
        {"keyword_fields": "Message"},
        {"placeholders": ["x"]},
        {"timestamp": 1},
        {"timestamp": []},
        {"logsources": [{"timestamp": "ts"}]},
    ],
)
def test_invalid_mappings(doc: object) -> None:
    with pytest.raises(MappingError):
        parse_mapping(doc)


def test_timestamp_column() -> None:
    assert parse_mapping({}).timestamp is None
    assert parse_mapping({"timestamp": "@timestamp"}).timestamp == ("@timestamp",)
    assert parse_mapping({"timestamp": ["event", "created"]}).timestamp == ("event", "created")
    assert load_mapping("windows").timestamp == ("TimeCreated",)


def test_load_mapping_from_file_and_errors(tmp_path: Path) -> None:
    p = tmp_path / "m.yml"
    p.write_text("name: mine\nfields: {Image: img}\n", encoding="utf-8")
    assert load_mapping(p).fields["Image"] == ("img",)
    with pytest.raises(MappingError):
        load_mapping("does-not-exist")
    bad = tmp_path / "bad.yml"
    for content in (b"a: [", b"name: 2026-02-30", "name: caf\u00e9".encode("latin-1")):
        bad.write_bytes(content)
        with pytest.raises(MappingError, match="invalid YAML"):
            load_mapping(bad)


def test_builtin_mappings_load() -> None:
    names = builtin_mappings()
    assert "windows" in names
    for n in names:
        m = load_mapping(n)
        assert m.sources
    assert IDENTITY.sources_for(LogSource(product="anything")) != []


def test_compiled_rule_keeps_one_part_per_log_source() -> None:
    from sigmaduck.compiler import _and, _or

    rule = load_rule_text(rule_yaml(DET, "{category: process_creation, product: windows}"))
    c = Compiler(load_mapping("windows")).compile(rule)
    assert [p.source for p in c.parts] == ["sysmon_process_creation", "security_4688_process_creation"]
    # The whole rule is exactly "some source condition holds and that source's body matches".
    assert c.expr == _or(_and([p.condition, p.body]) for p in c.parts)
    assert "Channel" in c.parts[0].condition_sql().inline()
    assert "Channel" not in c.parts[0].body_sql().inline()
    assert "NewProcessName" in c.parts[1].body_sql().inline()


def test_compiled_rule_drops_parts_that_cannot_match() -> None:
    class Schema:
        def column_type(self, path: tuple[str, ...]) -> str | None:
            return None if path == ("NewProcessName",) else "VARCHAR"

        def string_columns(self) -> list[tuple[str, ...]]:
            return []

    rule = load_rule_text(rule_yaml(DET, "{category: process_creation, product: windows}"))
    c = Compiler(load_mapping("windows"), schema=Schema()).compile(rule)
    assert [p.source for p in c.parts] == ["sysmon_process_creation"]
    assert c.sources == ["sysmon_process_creation", "security_4688_process_creation"]
