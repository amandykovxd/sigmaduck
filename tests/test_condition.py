from __future__ import annotations

import pytest

from sigmaduck.condition import Aggregation, And, Ident, Not, OfPattern, Or, RuleCondition, parse_condition, parse_rule_condition, resolve_pattern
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


def test_search_expression_parser_rejects_a_pipe() -> None:
    with pytest.raises(UnsupportedFeature) as e:
        p("sel | count() by host > 5")
    assert e.value.feature == "aggregation"


def agg(text: str) -> Aggregation | None:
    return parse_rule_condition(text, IDS).aggregation


def test_rule_condition_without_aggregation() -> None:
    assert parse_rule_condition("sel and not filter", IDS) == RuleCondition(And((Ident("sel"), Not(Ident("filter")))))


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ("sel | count() > 5", ("count", None, None, ">", 5)),
        ("sel | count() by host > 50", ("count", None, "host", ">", 50)),
        ("sel | count(TargetUserName) by IpAddress > 10", ("count", "TargetUserName", "IpAddress", ">", 10)),
        ("sel | count(dst_port) by src_ip >= 10", ("count", "dst_port", "src_ip", ">=", 10)),
        ("sel | count() by TaskName < 5", ("count", None, "TaskName", "<", 5)),
        ("sel | count() by x <= 5", ("count", None, "x", "<=", 5)),
        ("sel | count() by x == 1", ("count", None, "x", "=", 1)),
        ("sel | count() by x = 1", ("count", None, "x", "=", 1)),
        ("sel | sum(question_length) by src_ip > 300000", ("sum", "question_length", "src_ip", ">", 300000)),
        ("sel | min(a) < 1", ("min", "a", None, "<", 1)),
        ("sel | max(a.b-c) by d.e > 2", ("max", "a.b-c", "d.e", ">", 2)),
        ("sel | avg(bytes) by host > 1.5", ("avg", "bytes", "host", ">", 1.5)),
        ("sel|count()>5", ("count", None, None, ">", 5)),
        ("sel | count( f )by g>5", ("count", "f", "g", ">", 5)),
        ("sel | COUNT(Field) BY Group > 3", ("count", "Field", "Group", ">", 3)),
    ],
)
def test_aggregation_expressions(text: str, expected: tuple[object, ...]) -> None:
    a = agg(text)
    assert a is not None
    assert (a.function, a.field, a.group_by, a.op, a.value) == expected
    assert type(a.value) is type(expected[4])


def test_aggregation_keeps_search_expression_and_text() -> None:
    rc = parse_rule_condition("sel and not 1 of filter* | count(  x )  by  y  >  3", IDS)
    assert rc.search == And((Ident("sel"), Not(OfPattern(1, "filter*", ("filter", "filter_x")))))
    assert rc.aggregation is not None and rc.aggregation.text == "count( x ) by y > 3"


def test_near_is_unsupported() -> None:
    for text in ("sel | near kw", "sel | NEAR kw and not filter"):
        with pytest.raises(UnsupportedFeature) as e:
            agg(text)
        assert e.value.feature == "aggregation:near"


@pytest.mark.parametrize(
    "bad",
    [
        "sel | count()",
        "sel | count() by > 5",
        "sel | count() by a b > 5",
        "sel | count() > x",
        "sel | count() > -1",
        "sel | count() != 5",
        "sel | count(*) > 5",
        "sel | count(a, b) > 5",
        "sel | count() by a, b > 5",
        "sel | sum() > 5",
        "sel | avg() by a > 5",
        "sel | median(a) > 5",
        "sel | count() > 5 | count() > 6",
        "sel | ",
        "| count() > 5",
        "nope | count() > 5",
    ],
)
def test_invalid_aggregations(bad: str) -> None:
    with pytest.raises(ConditionSyntaxError):
        agg(bad)
