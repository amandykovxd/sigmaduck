"""A tiny SQL fragment builder that keeps user-controlled values out of the SQL text.

Rule values never get concatenated into SQL. They are carried as :class:`Param`
objects and rendered either as ``?`` placeholders (for execution, DuckDB binds them)
or, for human-readable output only, as escaped literals.
"""

from __future__ import annotations

import math
from collections.abc import Iterable, Sequence
from dataclasses import dataclass

from .errors import RuleParseError

ParamValue = str | int | float | bool | None

# DuckDB binds a Python int as HUGEINT (signed 128-bit); anything outside it is rejected
# when the query runs, which would end the whole hunt.
_INT128_MIN = -(1 << 127)
_INT128_MAX = (1 << 127) - 1


def check_bindable(value: ParamValue) -> None:
    """Raise :class:`RuleParseError` for a value DuckDB cannot bind as a parameter.

    Such a value makes only the rule that holds it an error, as a rejected regular
    expression is (the compiler runs this for every value, so the query never fails)."""
    if isinstance(value, int) and not isinstance(value, bool) and not _INT128_MIN <= value <= _INT128_MAX:
        raise RuleParseError("integer is outside the range of 128-bit integers (-2^127 to 2^127-1), which DuckDB cannot compare with")
    if isinstance(value, str):
        try:
            value.encode("utf-8")
        except UnicodeEncodeError:
            bad = next(c for c in value if "\ud800" <= c <= "\udfff")
            raise RuleParseError(
                f"text contains the lone surrogate U+{ord(bad):04X}: an escaped emoji pair such as \\ud83d\\ude00 "
                "is not valid text on its own; write the character itself"
            ) from None


@dataclass(frozen=True)
class Param:
    """A bound value. Rendered as ``?`` or, for display, as an escaped literal."""

    value: ParamValue

    def __post_init__(self) -> None:
        check_bindable(self.value)


Fragment = str | Param


class SQL:
    """An immutable sequence of raw SQL text and :class:`Param` placeholders.

    Raw text must only ever come from this package (keywords, operators, quoted
    identifiers); values go in as :class:`Param`.
    """

    __slots__ = ("_frags",)

    def __init__(self, *frags: Fragment | SQL) -> None:
        out: list[Fragment] = []
        for f in frags:
            if isinstance(f, SQL):
                out.extend(f._frags)
            else:
                out.append(f)
        self._frags: tuple[Fragment, ...] = tuple(out)

    @property
    def fragments(self) -> tuple[Fragment, ...]:
        return self._frags

    def __add__(self, other: SQL | Fragment) -> SQL:
        return SQL(self, other)

    def __eq__(self, other: object) -> bool:
        return isinstance(other, SQL) and self._frags == other._frags

    def __hash__(self) -> int:
        return hash(self._frags)

    def __repr__(self) -> str:
        return f"SQL({self.inline()!r})"

    @staticmethod
    def join(sep: str, items: Iterable[SQL]) -> SQL:
        parts: list[Fragment | SQL] = []
        for i, item in enumerate(items):
            if i:
                parts.append(sep)
            parts.append(item)
        return SQL(*parts)

    def params(self) -> list[ParamValue]:
        return [f.value for f in self._frags if isinstance(f, Param)]

    def text(self) -> str:
        """SQL with ``?`` placeholders, in the same order as :meth:`params`."""
        return "".join("?" if isinstance(f, Param) else f for f in self._frags)

    def inline(self) -> str:
        """SQL with every parameter rendered as an escaped literal (for display)."""
        return "".join(literal(f.value) if isinstance(f, Param) else f for f in self._frags)


TRUE = SQL("TRUE")
FALSE = SQL("FALSE")


def quote_ident(name: str) -> str:
    """Quote an identifier for DuckDB: wrap in double quotes, double embedded quotes."""
    if "\x00" in name:
        raise ValueError("identifier contains a NUL byte")
    if name == "":
        raise ValueError("empty identifier")
    return '"' + name.replace('"', '""') + '"'


def column_ref(path: Sequence[str]) -> str:
    """Quoted column reference; a multi-element path addresses a STRUCT field."""
    if not path:
        raise ValueError("empty column path")
    return ".".join(quote_ident(p) for p in path)


def literal(value: ParamValue) -> str:
    """Render a value as a DuckDB literal. Only used for display / ``compile`` output."""
    if value is None:
        return "NULL"
    if isinstance(value, bool):
        return "TRUE" if value else "FALSE"
    if isinstance(value, int):
        return str(value)
    if isinstance(value, float):
        if math.isnan(value) or math.isinf(value):
            return f"CAST('{value!r}' AS DOUBLE)"
        return repr(value)
    if isinstance(value, str):
        # Standard SQL string literal: backslash is not special in DuckDB '...' strings,
        # the only character that needs escaping is the single quote itself. NUL cannot
        # appear inside SQL text on every DuckDB build (the parser may stop at it), so
        # it is spliced in with chr(0).
        if "\x00" in value:
            return "(" + " || chr(0) || ".join(literal(part) for part in value.split("\x00")) + ")"
        return "'" + value.replace("'", "''") + "'"
    raise TypeError(f"cannot render {type(value).__name__} as SQL literal")
