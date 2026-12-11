from __future__ import annotations

import base64

import pytest
from hypothesis import given
from hypothesis import strategies as st

from sigmaduck.errors import UnsupportedFeature
from sigmaduck.values import WINDASH_CHARS, SigmaString, Wildcard, b64_offsets, encode_text

M, S = Wildcard.MULTI, Wildcard.SINGLE


@pytest.mark.parametrize(
    ("raw", "parts"),
    [
        ("abc", ("abc",)),
        ("*abc", (M, "abc")),
        ("a?c", ("a", S, "c")),
        ("C:\\Windows\\cmd.exe", ("C:\\Windows\\cmd.exe",)),  # lone backslash is literal
        ("C:\\\\Windows", ("C:\\Windows",)),  # \\ -> \
        ("\\*", ("*",)),  # escaped wildcard
        ("\\?", ("?",)),
        ("\\\\*", ("\\", M)),  # escaped backslash, then wildcard
        ("\\\\\\*", ("\\*",)),  # escaped backslash + escaped star
        ("\\\\\\\\", ("\\\\",)),  # four backslashes -> two
        ("\\\\\\", ("\\\\",)),  # three backslashes -> two (spec)
        ("trailing\\", ("trailing\\",)),
        ("", ()),
        ("**", (M, M)),
    ],
)
def test_parse_escaping(raw: str, parts: tuple[object, ...]) -> None:
    assert SigmaString.parse(raw).parts == parts


def test_like_pattern_escapes_sql_wildcards() -> None:
    s = SigmaString.parse("100%_done\\x*?")
    assert s.to_like_pattern() == "100\\%\\_done\\\\x%_"


def test_modifier_helpers_do_not_double_wildcards() -> None:
    s = SigmaString.parse("*abc*")
    assert s.contains() == s
    assert SigmaString.parse("abc").contains().parts == (M, "abc", M)
    assert SigmaString.parse("abc").startswith().parts == ("abc", M)
    assert SigmaString.parse("abc").endswith().parts == (M, "abc")


def test_str_roundtrip() -> None:
    for raw in ["a\\*b", "x*y?z", "\\\\*", "C:\\Win"]:
        s = SigmaString.parse(raw)
        assert SigmaString.parse(str(s)) == s


def test_windash_variants() -> None:
    out = {str(v) for v in SigmaString.parse(" -enc ").windash()}
    assert out == {f" {c}enc " for c in WINDASH_CHARS}
    # '/c' at the start is also a flag; dashes inside words are not touched
    out2 = {str(v) for v in SigmaString.parse("/c foo-bar").windash()}
    assert out2 == {f"{c}c foo-bar" for c in WINDASH_CHARS}
    # two flags -> 25 permutations
    assert len(SigmaString.parse(" -a -b").windash()) == 25


def test_windash_explosion_guard() -> None:
    with pytest.raises(UnsupportedFeature):
        SigmaString.parse(" -a -b -c -d -e -f -g").windash()


def test_plain_rejects_wildcards() -> None:
    with pytest.raises(UnsupportedFeature):
        SigmaString.parse("a*").plain()


def test_encodings() -> None:
    assert encode_text("cmd", "utf16le") == b"c\x00m\x00d\x00"
    assert encode_text("cmd", "wide") == b"c\x00m\x00d\x00"
    assert encode_text("cmd", "utf16be") == b"\x00c\x00m\x00d"
    assert encode_text("cmd", "utf16") == b"\xff\xfec\x00m\x00d\x00"
    with pytest.raises(ValueError):
        encode_text("x", "utf32")


def test_base64offset_known_values() -> None:
    # Same three variants pySigma produces for this value.
    assert list(b64_offsets(b"/bin/sh")) == ["L2Jpbi9za", "9iaW4vc2", "vYmluL3No"]


@given(st.binary(min_size=1, max_size=40), st.binary(max_size=10), st.binary(max_size=10))
def test_base64offset_finds_value_at_any_offset(value: bytes, prefix: bytes, suffix: bytes) -> None:
    """The property base64offset exists for: whatever surrounds the value, one of
    the three variants is a substring of the encoding of the whole blob."""
    blob = base64.b64encode(prefix + value + suffix).decode()
    variants = list(b64_offsets(value))
    assert variants[len(prefix) % 3] in blob
