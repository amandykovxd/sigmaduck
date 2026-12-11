"""Sigma string values: wildcards, escaping, and the string-level transformations
(windash, base64, base64offset, UTF-16 encodings).
"""

from __future__ import annotations

import base64
import enum
import itertools
import re
from collections.abc import Iterator
from dataclasses import dataclass

from .errors import UnsupportedFeature


class Wildcard(enum.Enum):
    MULTI = "*"
    SINGLE = "?"


Part = str | Wildcard

# Characters that a backslash escapes in a Sigma string. A backslash in front of any
# other character is a literal backslash (spec: "Escape Character").
_ESCAPABLE = frozenset("*?\\")

# The five dash-like characters the ``windash`` modifier permutes.
WINDASH_CHARS = ("-", "/", "–", "—", "―")
# Same rule as pySigma: a '-' or '/' that starts a word (not preceded by a word char,
# followed by one), e.g. the dash in " -enc" or the slash in "/c".
_WINDASH_RE = re.compile(r"\B[-/]\b")


@dataclass(frozen=True)
class SigmaString:
    """A parsed Sigma string: literal text interleaved with ``*`` / ``?`` wildcards.

    Adjacent literal parts are always merged, so two strings with the same meaning
    compare equal.
    """

    parts: tuple[Part, ...]

    @classmethod
    def parse(cls, raw: str) -> SigmaString:
        """Parse Sigma escaping: ``\\*``, ``\\?`` and ``\\\\`` are literals; ``*``/``?`` are wildcards."""
        parts: list[Part] = []
        buf: list[str] = []
        i, n = 0, len(raw)
        while i < n:
            c = raw[i]
            if c == "\\" and i + 1 < n and raw[i + 1] in _ESCAPABLE:
                buf.append(raw[i + 1])
                i += 2
                continue
            if c in "*?":
                if buf:
                    parts.append("".join(buf))
                    buf = []
                parts.append(Wildcard.MULTI if c == "*" else Wildcard.SINGLE)
            else:
                buf.append(c)
            i += 1
        if buf:
            parts.append("".join(buf))
        return cls(tuple(parts))

    @classmethod
    def literal(cls, text: str) -> SigmaString:
        """A string with no wildcards at all (used for encoded values)."""
        return cls((text,) if text else ())

    @classmethod
    def of(cls, *parts: Part) -> SigmaString:
        merged: list[Part] = []
        for p in parts:
            if isinstance(p, str):
                if not p:
                    continue
                if merged and isinstance(merged[-1], str):
                    merged[-1] = merged[-1] + p
                    continue
            merged.append(p)
        return cls(tuple(merged))

    # -- queries -----------------------------------------------------------------

    @property
    def has_wildcards(self) -> bool:
        return any(isinstance(p, Wildcard) for p in self.parts)

    def plain(self) -> str:
        """The literal text; raises if the string contains wildcards."""
        if self.has_wildcards:
            raise UnsupportedFeature("wildcard-in-encoded-value", str(self))
        return "".join(p for p in self.parts if isinstance(p, str))

    def startswith_wildcard(self) -> bool:
        return bool(self.parts) and self.parts[0] is Wildcard.MULTI

    def endswith_wildcard(self) -> bool:
        return bool(self.parts) and self.parts[-1] is Wildcard.MULTI

    # -- transformations -----------------------------------------------------------

    def contains(self) -> SigmaString:
        return self.startswith().endswith()

    def startswith(self) -> SigmaString:
        """``startswith`` modifier: value is a prefix, i.e. append ``*``."""
        if self.endswith_wildcard():
            return self
        return SigmaString.of(*self.parts, Wildcard.MULTI)

    def endswith(self) -> SigmaString:
        """``endswith`` modifier: value is a suffix, i.e. prepend ``*``."""
        if self.startswith_wildcard():
            return self
        return SigmaString.of(Wildcard.MULTI, *self.parts)

    def windash(self) -> list[SigmaString]:
        """All permutations of dash characters at word starts (``windash`` modifier)."""
        # Split every literal part into (text, slot, text, slot, ...) where slots are
        # positions that get one of WINDASH_CHARS.
        template: list[Part | None] = []  # None marks a slot
        for p in self.parts:
            if isinstance(p, Wildcard):
                template.append(p)
                continue
            last = 0
            for m in _WINDASH_RE.finditer(p):
                template.append(p[last : m.start()])
                template.append(None)
                last = m.end()
            template.append(p[last:])
        slots = sum(1 for t in template if t is None)
        if slots == 0:
            return [self]
        if slots > 6:  # 5**7 = 78125 variants -- refuse rather than explode
            raise UnsupportedFeature("windash-too-many-variants", str(self))
        out: list[SigmaString] = []
        for combo in itertools.product(WINDASH_CHARS, repeat=slots):
            it = iter(combo)
            out.append(SigmaString.of(*(next(it) if t is None else t for t in template)))
        return out

    def to_like_pattern(self) -> str:
        """A LIKE/ILIKE pattern using ``\\`` as the escape character."""
        out: list[str] = []
        for p in self.parts:
            if p is Wildcard.MULTI:
                out.append("%")
            elif p is Wildcard.SINGLE:
                out.append("_")
            else:
                assert isinstance(p, str)
                out.append(p.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_"))
        return "".join(out)

    def __str__(self) -> str:
        """Back to Sigma notation (re-escaped)."""
        out: list[str] = []
        for p in self.parts:
            if isinstance(p, Wildcard):
                out.append(p.value)
            else:
                out.append(re.sub(r"([*?\\])", r"\\\1", p))
        return "".join(out)


# -- encodings --------------------------------------------------------------------


def encode_text(text: str, encoding: str) -> bytes:
    """Apply one of the encoding modifiers: utf16le/wide, utf16be, utf16 (with BOM)."""
    if encoding in ("utf16le", "wide"):
        return text.encode("utf-16-le")
    if encoding == "utf16be":
        return text.encode("utf-16-be")
    if encoding == "utf16":
        return b"\xff\xfe" + text.encode("utf-16-le")
    raise ValueError(encoding)


def b64(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def b64_offsets(data: bytes) -> Iterator[str]:
    """The three ``base64offset`` variants.

    A byte string embedded at offset 0, 1 or 2 inside a larger blob encodes to three
    different base64 strings; the characters influenced by neighbouring bytes are cut
    off so the remaining middle part is stable. Same algorithm as pySigma.
    """
    start_offsets = (0, 2, 3)
    end_offsets = (None, -3, -2)
    for i in range(3):
        enc = base64.b64encode(i * b" " + data)
        yield enc[start_offsets[i] : end_offsets[(len(data) + i) % 3]].decode("ascii")
