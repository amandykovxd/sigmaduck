"""Tokenizer and recursive-descent parser for Sigma ``condition`` expressions.

Grammar (precedence from loosest to tightest, as in the Sigma spec)::

    expr      := or_expr
    or_expr   := and_expr ("or" and_expr)*
    and_expr  := not_expr ("and" not_expr)*
    not_expr  := "not" not_expr | primary
    primary   := "(" expr ")" | quantifier | IDENT
    quantifier:= (INT | "all" | "any") "of" (PATTERN | "them")

Keywords are matched case-insensitively. A ``|`` (legacy aggregation such as
``| count() by x > 5``) is rejected as unsupported.
"""

from __future__ import annotations

import fnmatch
import re
from collections.abc import Collection, Sequence
from dataclasses import dataclass

from .errors import ConditionSyntaxError, UnsupportedFeature


@dataclass(frozen=True)
class Ident:
    name: str


@dataclass(frozen=True)
class Not:
    operand: CondNode


@dataclass(frozen=True)
class And:
    operands: tuple[CondNode, ...]


@dataclass(frozen=True)
class Or:
    operands: tuple[CondNode, ...]


@dataclass(frozen=True)
class OfPattern:
    """``N of pattern`` / ``all of pattern`` after resolving the pattern.

    ``count`` is None for ``all``. ``names`` are the matched search identifiers.
    """

    count: int | None
    pattern: str
    names: tuple[str, ...]


CondNode = Ident | Not | And | Or | OfPattern

_TOKEN_RE = re.compile(r"\s*(?:(?P<lp>\()|(?P<rp>\))|(?P<pipe>\|)|(?P<word>[^\s()|]+))")
_KEYWORDS = frozenset({"and", "or", "not", "of", "them", "all", "any"})
_IDENT_RE = re.compile(r"^[A-Za-z0-9_\-.*]+$")


@dataclass(frozen=True)
class _Tok:
    kind: str  # "(", ")", "|", "kw", "word"
    value: str
    pos: int


def tokenize(text: str) -> list[_Tok]:
    toks: list[_Tok] = []
    pos = 0
    text = text.rstrip()
    while pos < len(text):
        m = _TOKEN_RE.match(text, pos)
        if m is None or m.end() == pos:
            raise ConditionSyntaxError(f"unexpected character at {pos} in {text!r}")
        if m.group("lp"):
            toks.append(_Tok("(", "(", m.start("lp")))
        elif m.group("rp"):
            toks.append(_Tok(")", ")", m.start("rp")))
        elif m.group("pipe"):
            toks.append(_Tok("|", "|", m.start("pipe")))
        else:
            w = m.group("word")
            if w.lower() in _KEYWORDS:
                toks.append(_Tok("kw", w.lower(), m.start("word")))
            else:
                toks.append(_Tok("word", w, m.start("word")))
        pos = m.end()
    return toks


class _Parser:
    def __init__(self, text: str, identifiers: Sequence[str]) -> None:
        self.text = text
        self.toks = tokenize(text)
        self.i = 0
        self.identifiers = list(identifiers)

    # helpers
    def _peek(self) -> _Tok | None:
        return self.toks[self.i] if self.i < len(self.toks) else None

    def _accept_kw(self, kw: str) -> bool:
        t = self._peek()
        if t is not None and t.kind == "kw" and t.value == kw:
            self.i += 1
            return True
        return False

    def _err(self, msg: str) -> ConditionSyntaxError:
        t = self._peek()
        where = f"at position {t.pos}" if t else "at end of input"
        return ConditionSyntaxError(f"{msg} {where} in condition {self.text!r}")

    # grammar
    def parse(self) -> CondNode:
        if not self.toks:
            raise ConditionSyntaxError("empty condition")
        node = self._or()
        t = self._peek()
        if t is not None:
            if t.kind == "|":
                raise UnsupportedFeature("aggregation", self.text)
            raise self._err(f"unexpected {t.value!r}")
        return node

    def _or(self) -> CondNode:
        ops = [self._and()]
        while self._accept_kw("or"):
            ops.append(self._and())
        return ops[0] if len(ops) == 1 else Or(tuple(ops))

    def _and(self) -> CondNode:
        ops = [self._not()]
        while self._accept_kw("and"):
            ops.append(self._not())
        return ops[0] if len(ops) == 1 else And(tuple(ops))

    def _not(self) -> CondNode:
        if self._accept_kw("not"):
            return Not(self._not())
        return self._primary()

    def _primary(self) -> CondNode:
        t = self._peek()
        if t is None:
            raise self._err("expected expression")
        if t.kind == "(":
            self.i += 1
            node = self._or()
            t2 = self._peek()
            if t2 is None or t2.kind != ")":
                raise self._err("expected ')'")
            self.i += 1
            return node
        if t.kind == "kw" and t.value in ("all", "any"):
            self.i += 1
            return self._of(None if t.value == "all" else 1)
        if t.kind == "word" and t.value.isdigit():
            nxt = self.toks[self.i + 1] if self.i + 1 < len(self.toks) else None
            if nxt is not None and nxt.kind == "kw" and nxt.value == "of":
                self.i += 1
                n = int(t.value)
                if n < 1:
                    raise self._err("quantifier must be >= 1")
                return self._of(n)
        if t.kind == "word":
            self.i += 1
            if "*" in t.value:
                raise ConditionSyntaxError(f"wildcard identifier {t.value!r} outside 'of' in {self.text!r}")
            if not _IDENT_RE.match(t.value):
                raise ConditionSyntaxError(f"invalid identifier {t.value!r} in {self.text!r}")
            if t.value not in self.identifiers:
                raise ConditionSyntaxError(f"unknown search identifier {t.value!r} in {self.text!r}")
            return Ident(t.value)
        raise self._err(f"unexpected {t.value!r}")

    def _of(self, count: int | None) -> CondNode:
        if not self._accept_kw("of"):
            raise self._err("expected 'of'")
        t = self._peek()
        if t is None:
            raise self._err("expected pattern or 'them'")
        self.i += 1
        if t.kind == "kw" and t.value == "them":
            pattern = "them"
            names = [n for n in self.identifiers if not n.startswith("_")]
        elif t.kind == "word" and _IDENT_RE.match(t.value):
            pattern = t.value
            names = resolve_pattern(pattern, self.identifiers)
        else:
            raise self._err(f"invalid pattern {t.value!r}")
        if not names:
            raise ConditionSyntaxError(f"pattern {pattern!r} matches no search identifier in {self.text!r}")
        return OfPattern(count, pattern, tuple(names))


def resolve_pattern(pattern: str, identifiers: Collection[str]) -> list[str]:
    """Identifiers matching a ``*``-wildcard pattern (full match, case-sensitive).

    Identifiers starting with ``_`` are excluded unless the pattern itself starts
    with ``_`` (spec: underscore identifiers are excluded by convention).
    """
    # fnmatch also understands ? and [..]; escape those so only * is special.
    escaped = "".join("[" + c + "]" if c in "?[]" else c for c in pattern)
    out = [i for i in identifiers if fnmatch.fnmatchcase(i, escaped)]
    if not pattern.startswith("_"):
        out = [i for i in out if not i.startswith("_")]
    return out


def parse_condition(text: str, identifiers: Sequence[str]) -> CondNode:
    """Parse ``text`` and validate identifier references against ``identifiers``."""
    return _Parser(text, identifiers).parse()
