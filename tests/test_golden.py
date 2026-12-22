"""Golden tests: the exact SQL for a few representative rules. In a file with several
rules, that of the last one, a correlation.

Regenerate after an intentional change with ``UPDATE_GOLDEN=1 pytest tests/test_golden.py``
and review the diff.
"""

from __future__ import annotations

import os
from pathlib import Path

import pytest

from sigmaduck import IDENTITY, Compiler, CorrelationRule, RuleSet, load_mapping, load_rules_text
from sigmaduck.correlation_sql import compile_correlation

GOLDEN = Path(__file__).parent / "golden"
CASES = sorted(GOLDEN.glob("*.yml"))


@pytest.mark.parametrize("rule_path", CASES, ids=[p.stem for p in CASES])
def test_golden_sql(rule_path: Path) -> None:
    mapping = load_mapping("windows") if "mapping" in rule_path.stem else IDENTITY
    rules = load_rules_text(rule_path.read_text(encoding="utf-8"), str(rule_path))
    rule = rules[-1]
    compiled = compile_correlation(Compiler(mapping), RuleSet(rules).resolve(rule)) if isinstance(rule, CorrelationRule) else Compiler(mapping).compile(rule)
    q = compiled.query("events")
    actual = f"{q.inline()};\n-- placeholders:\n{q.text()};\n-- params: {q.params()!r}\n"
    expected_path = rule_path.with_suffix(".sql")
    if os.environ.get("UPDATE_GOLDEN") or not expected_path.exists():
        expected_path.write_text(actual, encoding="utf-8")
    assert actual == expected_path.read_text(encoding="utf-8")
