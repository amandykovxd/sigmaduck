from __future__ import annotations

import pytest

from sigmaduck.condition import And, Ident, Not, OfPattern, Or, parse_condition, resolve_pattern
from sigmaduck.errors import ConditionSyntaxError, UnsupportedFeature

IDS = ["sel", "sel_a", "sel_b", "filter", "filter_x", "_hidden", "kw"]


def p(text: str):  # type: ignore[no-untyped-def]
    return parse_condition(text, IDS)


def test_precedence_and_binds_tighter_than_or() -> None:
    assert p("sel or sel_a and sel_b") == Or((Ident("sel"), And((Ident("sel_a"), Ident("sel_b")))))


def test_not_binds_tighter_than_and() -> None:
    assert p("sel and not filter") == And((Ident("sel"), Not(Ident("filter"))))
    assert p("not sel or kw") == Or((Not(Ident("sel")), Ident("kw")))


def test_parentheses() -> None:
    assert p("(sel or kw) and not (filter or filter_x)") == And((Or((Ident("sel"), Ident("kw"))), Not(Or((Ident("filter"), Ident("filter_x"))))))


def test_double_not_and_nesting() -> None:
    assert p("not not sel") == Not(Not(Ident("sel")))
    assert p("((sel))") == Ident("sel")


def test_keywords_case_insensitive() -> None:
    assert p("sel AND NOT filter") == p("sel and not filter")
    assert p("1 OF sel_*") == p("1 of sel_*")


def test_of_patterns() -> None:
    assert p("1 of sel*") == OfPattern(1, "sel*", ("sel", "sel_a", "sel_b"))
    assert p("all of filter*") == OfPattern(None, "filter*", ("filter", "filter_x"))
    assert p("any of sel_*") == OfPattern(1, "sel_*", ("sel_a", "sel_b"))
    assert p("2 of sel*") == OfPattern(2, "sel*", ("sel", "sel_a", "sel_b"))


def test_them_excludes_underscore_identifiers() -> None:
    node = p("all of them")
    assert isinstance(node, OfPattern)
    assert "_hidden" not in node.names
    assert set(node.names) == set(IDS) - {"_hidden"}


def test_pattern_matching_rules() -> None:
    assert resolve_pattern("*", IDS) == [i for i in IDS if not i.startswith("_")]
    assert resolve_pattern("_*", IDS) == ["_hidden"]
    assert resolve_pattern("sel", IDS) == ["sel"]  # full match, not prefix
    assert resolve_pattern("sel?", ["sel?", "selx"]) == ["sel?"]  # only * is a wildcard


def test_of_combined_with_operators() -> None:
    assert p("1 of sel_* and not 1 of filter*") == And((OfPattern(1, "sel_*", ("sel_a", "sel_b")), Not(OfPattern(1, "filter*", ("filter", "filter_x")))))


@pytest.mark.parametrize(
    "bad",
    ["", "sel and", "and sel", "sel or or kw", "(sel", "sel)", "unknown", "1 of nomatch*", "sel*", "sel kw", "0 of sel*", "all sel", "1 of"],
)
def test_syntax_errors(bad: str) -> None:
    with pytest.raises(ConditionSyntaxError):
        p(bad)


def test_aggregation_is_unsupported() -> None:
    with pytest.raises(UnsupportedFeature) as e:
        p("sel | count() by host > 5")
    assert e.value.feature == "aggregation"
