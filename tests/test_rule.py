from __future__ import annotations

from pathlib import Path

import pytest

from sigmaduck import RuleParseError, UnsupportedFeature, load_rule, load_rule_text
from sigmaduck.rule import AllOf, AnyOf, DetectionItem

BASE = "title: t\nlogsource: {product: windows, category: process_creation}\n"


def test_full_rule(tmp_path: Path) -> None:
    p = tmp_path / "r.yml"
    p.write_text(
        BASE
        + "id: 1234\nlevel: high\nstatus: test\ntags: [attack.t1059]\n"
        + "detection:\n  sel:\n    Image|endswith|cased: x\n    EventID: [1, 2]\n  condition: sel\n",
        encoding="utf-8",
    )
    r = load_rule(p)
    assert (r.title, r.id, r.level, r.status, r.tags) == ("t", "1234", "high", "test", ("attack.t1059",))
    assert r.logsource.category == "process_creation"
    assert str(r.logsource) == "product=windows,category=process_creation"
    assert r.detections["sel"] == AllOf((DetectionItem("Image", ("endswith", "cased"), ("x",)), DetectionItem("EventID", (), (1, 2))))
    assert r.conditions == ("sel",)


def test_search_identifier_shapes() -> None:
    r = load_rule_text(
        BASE
        + "detection:\n  kw: [a, b]\n  maps:\n    - A: 1\n    - B: 2\n  mixed:\n    - kw1\n    - C: 3\n"
        + "  single: abc\n  allkw:\n    '|all': [x, y]\n  condition: kw\n"
    )
    d = r.detections
    assert d["kw"] == DetectionItem(None, (), ("a", "b"))
    assert d["maps"] == AnyOf((AllOf((DetectionItem("A", (), (1,)),)), AllOf((DetectionItem("B", (), (2,)),))))
    assert isinstance(d["mixed"], AnyOf) and d["mixed"].items[0] == DetectionItem(None, (), ("kw1",))
    assert d["single"] == DetectionItem(None, (), ("abc",))
    assert d["allkw"] == AllOf((DetectionItem(None, ("all",), ("x", "y")),))


def test_condition_list() -> None:
    r = load_rule_text(BASE + "detection:\n  a: {X: 1}\n  b: {Y: 2}\n  condition: [a, b]\n")
    assert r.conditions == ("a", "b")


@pytest.mark.parametrize(
    "text",
    [
        "a: [",
        "",
        "- just a list",
        "logsource: {}\ndetection: {s: {a: 1}, condition: s}",  # no title
        "title: t\ndetection: {s: {a: 1}}",  # no condition
        "title: t\ndetection: notamap",
        "title: t\nlogsource: x\ndetection: {s: {a: 1}, condition: s}",
        "title: t\ndetection: {s: {}, condition: s}",
        "title: t\ndetection: {s: [], condition: s}",
        "title: t\ndetection: {s: {a: [[1]]}, condition: s}",
        "title: t\ndetection: {s: {a: {b: 1}}, condition: s}",
        "title: t\ndetection: {s: {a|: 1}, condition: s}",
        "title: t\ndetection: {s: [[1]], condition: s}",
        "title: t\ndetection: {s: true, condition: s}",
        "title: t\ndetection: {s: {a: 2024-01-01}, condition: s}",
        "title: t\ndetection: {s: {a: 1}, condition: 5}",
    ],
)
def test_invalid_rules(text: str) -> None:
    with pytest.raises(RuleParseError):
        load_rule_text(text)


@pytest.mark.parametrize(
    ("text", "feature"),
    [
        ("title: t\ncorrelation: {type: event_count}\n", "correlation-rule"),
        ("title: t\nfilter: {rules: [x]}\n", "sigma-filter"),
        ("title: t\naction: global\n", "multi-document-rule"),
        ("title: a\n---\ntitle: b\n", "multi-document-rule"),
    ],
)
def test_unsupported_rule_kinds(text: str, feature: str) -> None:
    with pytest.raises(UnsupportedFeature) as e:
        load_rule_text(text)
    assert e.value.feature == feature
