"""sigmaduck: compile Sigma detection rules to DuckDB SQL and hunt over JSONL / Parquet."""

from .compiler import CompiledRule, Compiler, LogSourceNotMapped, compile_rule
from .correlation import CorrelationRule, RuleSet, load_rules_text
from .errors import ConditionSyntaxError, MappingError, RuleParseError, RuleReferenceError, SigmaDuckError, UnsupportedFeature
from .mapping import IDENTITY, FieldMapping, load_mapping
from .rule import SigmaRule, load_rule, load_rule_text

__version__ = "0.1.0"

__all__ = [
    "IDENTITY",
    "CompiledRule",
    "Compiler",
    "ConditionSyntaxError",
    "CorrelationRule",
    "FieldMapping",
    "LogSourceNotMapped",
    "MappingError",
    "RuleParseError",
    "RuleReferenceError",
    "RuleSet",
    "SigmaDuckError",
    "SigmaRule",
    "UnsupportedFeature",
    "__version__",
    "compile_rule",
    "load_mapping",
    "load_rule",
    "load_rule_text",
    "load_rules_text",
]
