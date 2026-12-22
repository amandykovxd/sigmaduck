"""Exception hierarchy.

Every error raised for a bad or unsupported rule derives from :class:`SigmaDuckError`
so callers (the CLI, the coverage report) can catch one type.
"""

from __future__ import annotations


class SigmaDuckError(Exception):
    """Base class for all sigmaduck errors."""


class RuleParseError(SigmaDuckError):
    """The rule file is not a valid Sigma rule (bad YAML, missing keys, wrong types)."""


class ConditionSyntaxError(RuleParseError):
    """The ``condition`` expression could not be parsed."""


class RuleReferenceError(RuleParseError):
    """A correlation rule refers to a rule that is missing or ambiguous, or to itself."""


class MappingError(SigmaDuckError):
    """The field-mapping configuration is invalid."""


class UnsupportedFeature(SigmaDuckError):
    """The rule is valid Sigma but uses something this compiler does not implement.

    ``feature`` is a short, stable key (e.g. ``"modifier:expand"``, ``"aggregation"``)
    used to group failures in the coverage report.
    """

    def __init__(self, feature: str, detail: str = "") -> None:
        self.feature = feature
        self.detail = detail
        super().__init__(f"unsupported: {feature}" + (f" ({detail})" if detail else ""))
