"""Times with a time zone, in UTC.

DuckDB gives such a time to Python in the time zone of the session, and before version
2.0.1 only if the module pytz is installed. So a query returns a UTC ``TIMESTAMP`` instead,
and the zone is added to the value in Python. That works, with the same result, for every
DuckDB version and on every machine."""

from __future__ import annotations

import datetime as dt
from collections.abc import Callable
from functools import lru_cache
from typing import TYPE_CHECKING, Any, NamedTuple

import duckdb

from .sql import literal, quote_ident

if TYPE_CHECKING:
    from duckdb.sqltypes import DuckDBPyType

ZONED = ("timestamp with time zone", "timestamptz_ns")
NESTED = ("list", "array", "map", "struct", "tuple", "union")


class Utc(NamedTuple):
    sql: str  # the value, with its times with a time zone as UTC TIMESTAMP
    read: Callable[[Any], Any]  # adds the zone to them in what Python gets for the value


@lru_cache(maxsize=256)
def in_utc(expr: str, ctype: str) -> Utc:
    """How to query an SQL expression that has the DuckDB type ``ctype``. The times can also
    be in lists, structs and the values of maps. Without any, ``sql`` is ``expr`` itself."""
    unchanged = Utc(expr, lambda v: v)
    if not any(z in ctype.lower() for z in ZONED):
        return unchanged
    try:
        with duckdb.connect() as con:
            t = con.sqltype(ctype)
    except duckdb.Error:  # a struct with an empty name; not every version can read that
        return unchanged
    return _in_utc(expr, t) or unchanged


def _in_utc(expr: str, t: DuckDBPyType, depth: int = 1) -> Utc | None:
    if t.id in ZONED:
        return Utc(f"timezone('UTC', {expr})", _add_zone)
    children: dict[str, Any] = dict(t.children) if t.id in NESTED else {}
    item = f"__sigmaduck_item{depth}"  # of a list, or of the values of a map
    if t.id in ("list", "array"):
        inner = _in_utc(item, children["child"], depth + 1)
        if inner is not None:
            read = inner.read
            return Utc(f"[{inner.sql} FOR {item} IN {expr}]", lambda v: v and [read(x) for x in v])
    elif t.id == "map" and children["key"].id not in NESTED:  # else Python does not get a dict
        inner = _in_utc(item, children["value"], depth + 1)
        if inner is not None:
            read = inner.read
            return Utc(f"map(map_keys({expr}), [{inner.sql} FOR {item} IN map_values({expr})])", lambda v: v and {k: read(x) for k, x in v.items()})
    elif t.id == "struct" and all(map(quotable, children)):
        members = {name: f"struct_extract({expr}, {literal(name)})" for name in children}
        zoned = {name: utc for name, child in children.items() if (utc := _in_utc(members[name], child, depth))}
        if zoned:
            members |= {name: utc.sql for name, utc in zoned.items()}
            packed = ", ".join(f"{quote_ident(name)} := {sql}" for name, sql in members.items())
            return Utc(f"CASE WHEN {expr} IS NOT NULL THEN struct_pack({packed}) END", lambda v: v and v | {n: utc.read(v[n]) for n, utc in zoned.items()})
    return None


def quotable(name: str) -> bool:
    """Whether SQL can refer to a column or struct member with this name."""
    return name != "" and "\x00" not in name


def _add_zone(v: Any) -> Any:
    if isinstance(v, dt.datetime):
        return v.replace(tzinfo=dt.timezone.utc)
    return v and f"{v}+00"  # text, for a year that Python does not have
