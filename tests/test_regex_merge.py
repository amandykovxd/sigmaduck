"""ORed string matches on one column are merged into a single RE2 alternation.
The merged form must match exactly what the separate (I)LIKE tests match."""

from __future__ import annotations

import duckdb
from hypothesis import given, settings
from hypothesis import strategies as st

from sigmaduck import Compiler
from sigmaduck.compiler import MAX_ALTERNATIVES, sigma_to_regex
from sigmaduck.engine import Dataset
from sigmaduck.rule import AllOf, DetectionItem, LogSource, SigmaRule
from sigmaduck.values import SigmaString

# Values: literal text from a small alphabet that includes regex and LIKE
# metacharacters, plus Sigma wildcards (escaped and unescaped).
ATOMS = st.sampled_from(["a", "B", "c", ".", "\\", "%", "_", "(", ")", "[", "|", "$", "^", "+", "{", " ", "\n", "-", "*", "?", "\\*", "\\?", "ä", "Ä"])
VALUE = st.lists(ATOMS, max_size=6).map("".join)
DATA = st.text(st.sampled_from(list("aBc.\\%_()[|$^+{ \n-*?äÄAbC")), max_size=12)


def _rule(values: list[str], mods: tuple[str, ...]) -> SigmaRule:
    item = DetectionItem("v", mods, tuple(values))
    return SigmaRule("t", None, None, None, LogSource(), {"s": AllOf((item,))}, ("s",))


def _matches(db: duckdb.DuckDBPyConnection, rule: SigmaRule, merge: bool) -> list[int]:
    ds = Dataset.from_relation(db, "events")
    q = Compiler(schema=ds, merge_regex=merge).compile(rule).query("events")
    return sorted(r[0] for r in db.execute(q.text(), q.params()).fetchall())


@settings(max_examples=300, deadline=None)
@given(
    values=st.lists(VALUE, min_size=2, max_size=5),
    data=st.lists(DATA, min_size=1, max_size=8),
    mods=st.sampled_from([(), ("contains",), ("startswith",), ("endswith",), ("cased",), ("contains", "cased")]),
)
def test_merged_regex_equals_separate_like_tests(values: list[str], data: list[str], mods: tuple[str, ...]) -> None:
    db = duckdb.connect()
    db.execute("CREATE TABLE events (id INTEGER, v VARCHAR)")
    db.executemany("INSERT INTO events VALUES (?, ?)", list(enumerate(data)))
    rule = _rule(values, mods)
    assert _matches(db, rule, True) == _matches(db, rule, False)


def test_sigma_to_regex_anchoring_and_escaping() -> None:
    assert sigma_to_regex(SigmaString.parse("*\\cmd.exe")) == "\\\\cmd\\.exe$"
    assert sigma_to_regex(SigmaString.parse("cmd*")) == "^cmd"
    assert sigma_to_regex(SigmaString.parse("*a?b*")) == "a.b"
    assert sigma_to_regex(SigmaString.parse("x")) == "^x$"
    assert sigma_to_regex(SigmaString.literal("a\x00b\n")) == "^a\\x{00}b\\x{0a}$"


def test_long_lists_are_split_into_several_regexes() -> None:
    values = [f"v{i}" for i in range(MAX_ALTERNATIVES * 2 + 1)]
    compiled = Compiler().compile(_rule(values, ("endswith",)))
    assert len(compiled.regexes) == 3
    assert compiled.where.text().count("regexp_matches") == 3


def test_single_value_and_mixed_columns_are_not_merged() -> None:
    compiled = Compiler().compile(_rule(["only"], ("contains",)))
    assert compiled.regexes == []
    assert "ILIKE" in compiled.where.text()
