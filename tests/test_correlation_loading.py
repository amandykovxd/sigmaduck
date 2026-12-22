"""Correlation rules: YAML with one or several documents, and references between rules."""

from __future__ import annotations

from pathlib import Path

import pytest

from sigmaduck import RuleParseError, RuleReferenceError, SigmaRule, UnsupportedFeature, load_rule_text
from sigmaduck.correlation import CorrelationRule, CountCondition, Rule, RuleSet, load_rules_text
from sigmaduck.engine import load_rules


def base(name: str, *, id: str | None = None, value: str = "1") -> str:
    return f"title: {name}\n" + (f"id: {id}\n" if id else "") + f"name: {name}\nlogsource: {{}}\ndetection:\n  s: {{EventID: {value}}}\n  condition: s\n"


def corr(body: str = "", *, title: str = "corr", type: str = "event_count", rules: str = "[a]", extra: str = "condition: {gte: 2}") -> str:
    lines = [f"type: {type}", f"rules: {rules}", "group-by: [User]", "timespan: 5m", *extra.splitlines()]
    return f"title: {title}\nname: {title}\n{body}correlation:\n" + "".join(f"  {line}\n" for line in lines if line)


def one(text: str) -> CorrelationRule:
    (rule,) = load_rules_text(text)
    assert isinstance(rule, CorrelationRule)
    return rule


def docs(*texts: str) -> str:
    return "---\n".join(texts)


# --- one correlation -----------------------------------------------------------------


def test_every_attribute() -> None:
    r = one("""
title: Many accounts from one address
id: 4d0a2c83-0000-4000-8000-000000000001
name: spray
status: test
level: high
tags: [attack.t1110.003]
generate: true
correlation:
  type: value_count
  rules: [failed_logon, 4d0a2c83-0000-4000-8000-000000000002]
  group-by: [ip, Computer]
  timespan: 90m
  aliases:
    ip:
      failed_logon: IpAddress
      4d0a2c83-0000-4000-8000-000000000002: src_ip
  condition:
    field: [TargetUserName, TargetDomainName]
    gt: 100
    lte: 200
""")
    assert (r.title, r.id, r.name, r.status, r.level) == ("Many accounts from one address", "4d0a2c83-0000-4000-8000-000000000001", "spray", "test", "high")
    assert r.tags == ("attack.t1110.003",)
    assert (r.type, r.rules) == ("value_count", ("failed_logon", "4d0a2c83-0000-4000-8000-000000000002"))
    assert (r.group_by, r.timespan, r.timespan_seconds) == (("ip", "Computer"), "90m", 5400)
    assert (r.condition, r.fields) == (CountCondition((("gt", 100), ("lte", 200))), ("TargetUserName", "TargetDomainName"))
    assert r.aliases == {"ip": {"failed_logon": "IpAddress", "4d0a2c83-0000-4000-8000-000000000002": "src_ip"}}
    assert r.generate is True
    assert r.text == "value_count(TargetUserName, TargetDomainName) > 100 and <= 200 by ip, Computer within 90m"


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        (corr(), "event_count >= 2 by User within 5m"),
        (corr(type="temporal", rules="[a, b]", extra=""), "temporal(a, b) by User within 5m"),
        (corr(type="temporal_ordered", rules="[a, b]", extra="condition: {eq: 2}"), "temporal_ordered(a, b) = 2 by User within 5m"),
        (corr(extra="condition: {neq: 3}"), "event_count <> 3 by User within 5m"),
    ],
)
def test_one_line_description(text: str, expected: str) -> None:
    assert one(text).text == expected


def test_accepted_variants() -> None:
    r = one("title: t\ncorrelation:\n  type: event_count\n  rules: a\n  group-by: User\n  timespan: 5m\n  generate: true\n  condition: {gte: 1}\n")
    assert (r.rules, r.group_by, r.generate) == (("a",), ("User",), True)  # single names, 'generate' where pySigma has it
    r = one("title: t\ncorrelation:\n  type: event_count\n  rules: [a]\n  timespan: 5m\n  condition: {gte: 1}\n")
    assert (r.group_by, r.generate) == ((), False)
    assert r.text == "event_count >= 1 within 5m"


@pytest.mark.parametrize(
    ("text", "message"),
    [
        ("correlation: {type: event_count}\n", "missing title"),
        ("title: t\ncorrelation: [a]\n", "'correlation' must be a mapping"),
        (corr(type="near"), "unknown correlation type 'near'; expected one of event_count, value_count, temporal, temporal_ordered"),
        (corr(rules="[]"), "refers to no rules"),
        (corr(rules="[a, {b: c}]"), "correlation.rules must be a list of names"),
        (corr(rules="[a, b, a]"), "rule 'a' is listed twice"),
        ("title: t\ncorrelation: {type: event_count, rules: [a], condition: {gte: 1}}\n", "missing timespan"),
        (corr().replace("5m", "5M"), "invalid timespan '5M': expected a positive number followed by s, m, h or d"),
        (corr().replace("5m", "300"), "invalid timespan '300'"),
        (corr().replace("5m", "9999999d"), "invalid timespan '9999999d': longer than 1000 years"),
        (corr(extra=""), "event_count needs a condition such as 'gte: 10'"),
        (corr(extra="condition: a or b"), "event_count needs a condition"),
        (corr(extra="condition: {ge: 2}"), "unknown condition operator 'ge'; expected one of gt, gte, lt, lte, eq, neq"),
        (corr(extra="condition: {gte: many}"), "'gte' needs a whole number, got 'many'"),
        (corr(extra="condition: {gte: 2.5}"), "'gte' needs a whole number, got 2.5"),
        (corr(extra="condition: {gte: true}"), "'gte' needs a whole number, got True"),
        (corr(extra=f"condition: {{lte: {2**63}}}"), "the number of condition 'lte' is too large"),
        (corr(type="value_count"), "value_count needs condition.field"),
        (corr(type="value_count", extra="condition: {field: User}"), "the condition has no comparison"),
        (corr(extra="condition: {field: User, gte: 2}"), "condition.field is only used by value_count, not by event_count"),
        (corr("generate: 1\n"), "'generate' must be either true or false"),
        (corr("generate: [true]\n"), "'generate' must be either true or false"),
        (corr("generate: false\n", extra="condition: {gte: 2}\ngenerate: true"), "'generate' must be either true or false"),
        (corr(extra="condition: {gte: 2}\naliases: [ip]"), "aliases must map each alias to {rule name: field}"),
        (corr(extra="condition: {gte: 2}\naliases: {ip: IpAddress}"), "aliases must map each alias to {rule name: field}"),
        (corr(extra="condition: {gte: 2}\naliases: {ip: {a: [x, y]}}"), "alias 'ip' must give one field name per rule"),
        # conditions that no count can satisfy: the rule would run and never match
        (corr(extra="condition: {eq: 0}"), "the condition '= 0' can never hold: the count is always 1 or more"),
        (corr(extra="condition: {gt: 5, lt: 6}"), "the condition '> 5 and < 6' can never hold"),
        (corr(type="temporal", rules="[a, b]", extra="condition: {gte: 3}"), "can never hold: the count is always between 1 and 2, the number of rules"),
        (corr(type="value_count", extra="condition: {field: User, lt: 0}"), "the count is always 0 or more"),
    ],
)
def test_invalid_correlations(text: str, message: str) -> None:
    with pytest.raises(RuleParseError) as e:
        load_rules_text(text, "dir/corr.yml")
    assert str(e.value).startswith("dir/corr.yml: ")
    assert message in str(e.value)


def test_condition_outcomes_cover_every_count() -> None:
    # outcomes() looks at a few counts only; compare with looking at all of them
    ops = ["gt", "gte", "lt", "lte", "eq", "neq"]
    cases = [CountCondition(((op, v),)) for op in ops for v in range(-1, 6)]
    cases += [CountCondition(((a, v), (b, w))) for a in ops for b in ops if a != b for v in range(5) for w in range(5)]
    for c in cases:
        for low, high in ((0, None), (1, None), (1, 1), (1, 3)):
            every = [c.holds(n) for n in range(low, 9 if high is None else high + 1)]
            got = c.outcomes(low, high)

            def changes(values: list[bool]) -> list[bool]:
                return [v for i, v in enumerate(values) if i == 0 or v != values[i - 1]]

            assert changes(got) == changes(every), (c, low, high)


# --- several documents -----------------------------------------------------------------

BRUTE_FORCE = """
title: Failed logons followed by a success
level: high
correlation:
  type: temporal_ordered
  rules: [many_failures, success]
  group-by: [User]
  timespan: 10m
---
title: Many failed logons
name: many_failures
correlation:
  type: event_count
  rules: [failure]
  group-by: [User]
  timespan: 10m
  condition: {gte: 10}
---
title: Failed logon
name: failure
logsource: {product: windows, service: security}
detection: {selection: {EventID: 4625}, condition: selection}
---
title: Successful logon
name: success
logsource: {product: windows, service: security}
detection: {selection: {EventID: 4624}, condition: selection}
"""


def test_multi_document_file(tmp_path: Path) -> None:
    path = tmp_path / "brute_force.yml"
    path.write_text(BRUTE_FORCE, encoding="utf-8")
    rules, failures = load_rules([tmp_path])
    assert failures == []
    assert [(type(r).__name__, r.name, r.source, r.document) for r in rules] == [
        ("CorrelationRule", None, str(path), 1),
        ("CorrelationRule", "many_failures", str(path), 2),
        ("SigmaRule", "failure", str(path), 3),
        ("SigmaRule", "success", str(path), 4),
    ]
    assert rules[3].location == f"{path} (document 4)"
    top = rules[0]
    assert isinstance(top, CorrelationRule)
    tree = RuleSet(rules).resolve(top)
    assert [c.rule.name if not isinstance(c, SigmaRule) else c.name for c in tree.children] == ["many_failures", "success"]
    assert [r.name for r in tree.base_rules()] == ["failure", "success"]


def test_a_bad_document_does_not_affect_the_others(tmp_path: Path) -> None:
    (tmp_path / "r.yml").write_text(docs(base("a"), "title: no detection\nid: x1\nname: b\n", corr(rules="[a, b]")), encoding="utf-8")
    rules, failures = load_rules([tmp_path / "r.yml"])
    assert [r.title for r in rules] == ["a", "corr"]
    (f,) = failures
    assert f.path == f"{tmp_path / 'r.yml'} (document 2)"
    assert f.error == f"{f.path}: missing or invalid detection"
    assert f.names == ("x1", "b")


def test_action_documents_are_one_failure_per_file(tmp_path: Path) -> None:
    (tmp_path / "old.yml").write_text("action: global\ntitle: t\n---\n" + base("a") + "---\n" + base("b"), encoding="utf-8")
    rules, failures = load_rules([tmp_path])
    assert rules == []
    assert [(f.path, f.feature) for f in failures] == [(str(tmp_path / "old.yml"), "multi-document-rule")]


def test_single_rule_loader_points_to_the_other_one() -> None:
    for text, feature in ((corr(), "correlation-rule"), (docs(base("a"), base("b")), "multi-document-rule")):
        with pytest.raises(UnsupportedFeature, match="see load_rules") as e:
            load_rule_text(text)
        assert e.value.feature == feature


# --- references --------------------------------------------------------------------------


def resolve(*files: str, not_loaded: dict[str, str] | None = None) -> list[Rule]:
    """The children of the last rule; every argument is a file with one or more documents."""
    rules = [r for i, text in enumerate(files) for r in load_rules_text(text, f"f{i}.yml")]
    top = rules[-1]
    assert isinstance(top, CorrelationRule)
    return [c if isinstance(c, SigmaRule) else c.rule for c in RuleSet(rules, not_loaded).resolve(top).children]


def test_reference_by_id_and_by_name() -> None:
    children = resolve(base("a", id="11111111-0000-4000-8000-000000000000"), base("b"), corr(rules="[b, 11111111-0000-4000-8000-000000000000]"))
    assert [c.title for c in children] == ["b", "a"]


def test_title_is_not_a_reference() -> None:
    with pytest.raises(RuleReferenceError, match="the rule 'a' it refers to is not among the loaded rules"):
        resolve(base("a").replace("name: a\n", ""), corr())


def test_missing_reference() -> None:
    with pytest.raises(RuleReferenceError) as e:
        resolve(base("a"), corr(rules="[a, nope]"))
    assert str(e.value) == "f1.yml: the rule 'nope' it refers to is not among the loaded rules"
    with pytest.raises(RuleReferenceError) as e:
        resolve(base("a"), corr(rules="[a, nope]"), not_loaded={"nope": "x.yml: missing title"})
    assert str(e.value) == "f1.yml: the rule 'nope' it refers to could not be loaded: x.yml: missing title"


def test_ambiguous_reference() -> None:
    with pytest.raises(RuleReferenceError) as e:
        resolve(base("a"), docs(base("b"), base("a", value="2")), corr())
    assert str(e.value) == "f2.yml: 'a' is ambiguous, it is the id or name of 2 rules: f0.yml, f1.yml (document 2)"
    # an id of one rule that is the name of another
    with pytest.raises(RuleReferenceError, match="ambiguous"):
        resolve(base("a"), base("b", id="a"), corr())


def test_names_are_looked_up_in_the_same_file_first() -> None:
    children = resolve(base("a", value="1"), docs(base("a", value="2"), corr()))
    assert [c.location for c in children] == ["f1.yml (document 1)"]
    with pytest.raises(RuleReferenceError, match="ambiguous"):
        resolve(docs(base("a", value="1"), base("a", value="2"), corr()))


def test_the_same_rule_given_twice_is_not_ambiguous() -> None:
    assert [c.location for c in resolve(base("a"), base("a"), corr())] == ["f0.yml"]


def test_circular_references() -> None:
    with pytest.raises(RuleReferenceError) as e:
        resolve(corr(title="self", rules="[self]"))
    assert str(e.value) == "f0.yml: circular reference: self -> self"
    with pytest.raises(RuleReferenceError) as e:
        resolve(base("a"), corr(title="x", rules="[a, y]"), corr(title="y", rules="[z]"), corr(title="z", rules="[x]"))
    assert str(e.value) == "f2.yml: circular reference: z -> x -> y -> z"


def test_two_paths_to_one_rule_are_not_circular() -> None:
    assert [c.title for c in resolve(base("a"), corr(title="x"), corr(title="y"), corr(title="top", rules="[x, y, a]"))] == ["x", "y", "a"]


def test_one_rule_by_id_and_by_name() -> None:
    with pytest.raises(RuleReferenceError, match="rule 'a' is listed twice, by id and by name"):
        resolve(base("a", id="i1"), corr(rules="[a, i1]"))


def test_aliases_name_the_rules_of_the_correlation() -> None:
    files = [base("a", id="i1"), base("b")]
    aliases = "condition: {gte: 2}\naliases: {ip: {a: IpAddress, b: src_ip}, user: {b: account}}"
    rules = [r for i, t in enumerate([*files, corr(rules="[i1, b]", extra=aliases)]) for r in load_rules_text(t, f"f{i}.yml")]
    assert isinstance(rules[2], CorrelationRule)
    tree = RuleSet(rules).resolve(rules[2])
    assert [tree.field_name("ip", i) for i in (0, 1)] == ["IpAddress", "src_ip"]
    assert [tree.field_name("user", i) for i in (0, 1)] == ["user", "account"]  # no entry for a: the field 'user'
    assert [tree.field_name("Computer", i) for i in (0, 1)] == ["Computer", "Computer"]
    with pytest.raises(RuleReferenceError, match="alias 'ip' is defined for 'c', which is not one of the rules"):
        resolve(*files, base("c"), corr(rules="[a, b]", extra="condition: {gte: 2}\naliases: {ip: {a: x, c: y}}"))
    with pytest.raises(RuleReferenceError, match="alias 'ip' is defined twice for the same rule"):
        resolve(*files, corr(rules="[a, b]", extra="condition: {gte: 2}\naliases: {ip: {a: x, i1: y}}"))


def test_building_blocks() -> None:
    def blocks(*texts: str) -> list[str]:
        rules = [r for i, t in enumerate(texts) for r in load_rules_text(t, f"f{i}.yml")]
        return [r.title for r in RuleSet(rules).building_blocks(rules)]

    a, b = base("a"), base("b")
    assert blocks(a, b) == []
    assert blocks(a, b, corr()) == ["a"]
    assert blocks(a, b, corr("generate: true\n")) == []
    assert blocks(a, b, corr(title="x"), corr(title="y", rules="[a, b]")) == ["a", "b"]
    # a rule that one correlation wants reported stays reported
    assert blocks(a, b, corr(title="x"), corr("generate: true\n", title="y", rules="[a]")) == []
    # nested: the inner correlation is a building block too
    assert blocks(a, b, corr(title="x"), corr(title="y", rules="[x, b]")) == ["a", "x", "b"]
    # a correlation with an unresolved reference still marks the rules it does find
    assert blocks(a, b, corr(rules="[a, nope]")) == ["a"]
