"""sigmaduck: compile Sigma detection rules to DuckDB SQL and hunt over JSONL / Parquet."""

from .errors import ConditionSyntaxError, MappingError, RuleParseError, SigmaDuckError, UnsupportedFeature
from .rule import SigmaRule, load_rule, load_rule_text

__version__ = "0.1.0"

__all__ = [
    "ConditionSyntaxError",
    "MappingError",
    "RuleParseError",
    "SigmaDuckError",
    "SigmaRule",
    "UnsupportedFeature",
    "__version__",
    "load_rule",
    "load_rule_text",
]
