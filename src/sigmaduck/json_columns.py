"""The columns of JSON logs.

DuckDB detects them from a sample, the first 20,480 events of each file, for every query
again. Rules would not see a field that appears later. So all events are looked at, but only
once. If they have the columns of the sample, DuckDB goes on as before, otherwise it is told
the columns."""

from __future__ import annotations

import glob
import gzip
import re
import shutil
import tempfile
import weakref
from collections.abc import Sequence
from contextlib import suppress
from functools import cached_property
from pathlib import Path

import duckdb

from .sql import literal, quote_ident
from .utc import quotable

SAMPLE_SIZE = 20480  # the number of events in each file that DuckDB detects the columns from
MAX_KEYS = 1.0  # different keys for each byte of an average event. To look at all events takes up to about 10 s per GB then
ONE_PER_LINE = r"(FORMAT csv, HEADER false, QUOTE '', ESCAPE '', DELIMITER E'\x01')"  # compressed if the file is a .zst
NO_MAPS = ", field_appearance_threshold = 0, map_inference_threshold = 10000"

# DuckDB detects more kinds of dates than it reads if it is told the types: then it does not
# know dates like 12-31-2026, and the versions 1.5.2 to 1.5.6 ignore the offset of a time. So it
# reads all dates as text in a log that has any of these. The formats are in DuckDB's order.
DATE = r"\b(?:DATE|TIMESTAMP(?: WITH TIME ZONE)?)"
OTHER_DATES = r'[^\\]"\s*\d{1,2}-\d{1,2}-\d' + ("" if duckdb.__version__ >= "2" else r"|:\d\d(\.\d+)?[+-][\d:]*[1-9]")

FORMATS = {
    "DATE": ["%y-%m-%d", "%d-%m-%y", "%d-%m-%Y", "%m-%d-%y", "%m-%d-%Y"],
    "TIMESTAMP": ["%y-%m-%d %H:%M:%S", "%d-%m-%y %H:%M:%S", "%d-%m-%Y %H:%M:%S", "%m-%d-%y %I:%M:%S %p", "%m-%d-%Y %I:%M:%S %p"],
}

# The first line of an array, of an object with a line for each field, or of a zstd file, which Python cannot read.
NOT_LINES = re.compile(rb"\[\s*(\{.*)?|\{(.*\[)?|\(\xb5/\xfd.*", re.DOTALL)

Columns = dict[str, str]  # name to type


class JsonLog:
    def __init__(self, con: duckdb.DuckDBPyConnection, paths: Sequence[str], sample_size: int | None = None) -> None:
        self.con = con
        self.paths = paths
        self.files = f"{self.file_list()}, format = 'auto'"
        self.sample_size = sample_size  # the columns come from that many events of each file, or from all

    def table(self) -> str:
        """The files as a table in SQL, with all columns."""
        sample_size = self.sample_size or SAMPLE_SIZE
        view = f"read_json({self.files}, union_by_name = true, sample_size = {sample_size})"
        sampled = self._detect(self.files, sample_size)
        if duckdb.__version__ < "1.3":  # it reads a file with only one thread if it is not told the format
            lines = self.files.removesuffix("'auto'") + "'newline_delimited'"
            with suppress(duckdb.Error):
                self.files = lines if self._detect(lines, sample_size) == sampled else self.files
        objects = any("(" in ctype for ctype in sampled.values())  # they can have ids as keys
        if self.sample_size is None and objects and self._keys_per_byte() > MAX_KEYS:
            self.sample_size = SAMPLE_SIZE
        columns = sampled if self._needs_copy(sampled) else self._detect_all(self.files, sampled)
        # What is null in a sample can have any value later, but DuckDB 2 would read it as null.
        null = self.sample_size is not None and any('"NULL"' in ctype for ctype in columns.values())
        if columns != sampled or null or self._is_one_column(columns):
            columns = self._readable(columns)
            if columns:
                return self._told(columns)
            self.sample_size = sample_size
        return view

    def without_broken_lines(self) -> tuple[JsonLog | None, str]:
        """A temporary copy of the log without the lines that are not valid JSON, and a warning, or
        None if all lines are. Raises DuckDB's error if there is no event, or if a file does not have
        one in each line. (With ``ignore_errors``, DuckDB would read a broken line as an event of nulls.)"""
        files, events, broken, first, error = [], 0, 0, "", None
        for file in self.each_file:
            name = literal(glob.escape(file))
            try:
                events += self.con.execute(f"SELECT count(*) FROM read_json_objects({name}, format = 'auto')").fetchall()[0][0]
                files.append(glob.escape(file))
                continue
            except duckdb.InvalidInputException as e:
                error = e
            # Not with format = 'auto': DuckDB 1.1 does not come to an end then if the first line is broken.
            lines = f"""(SELECT CAST(json AS VARCHAR) AS line, coalesce(json_valid(json), false) AS good
                FROM read_json_objects({name}, format = 'newline_delimited', ignore_errors = true))"""
            count = "count(*) FILTER (good AND ltrim(line) LIKE '{%'), count(*) FILTER (NOT good), min(i) FILTER (NOT good)"
            good, bad, nth = self.con.execute(f"SELECT {count} FROM (SELECT *, row_number() OVER () AS i FROM {lines})").fetchall()[0]
            start, number = b"", 0
            with gzip.open(file) if file.lower().endswith(".gz") else open(file, "rb") as f:
                for number, line in enumerate(f, 1):  # noqa: B007
                    if text := line.strip(b"\xef\xbb\xbf \t\r\n\v\f"):  # DuckDB does not count empty lines
                        start, nth = start or text, (nth or 0) - 1
                        if nth == 0:
                            break
            if not bad or NOT_LINES.fullmatch(start):
                raise error
            events, broken, first = events + good, broken + bad, first or f"line {number} of {file}"
            folder = tempfile.mkdtemp(prefix="sigmaduck-")
            weakref.finalize(self.con, shutil.rmtree, folder, ignore_errors=True)
            # A folder like day=1 is a column, and DuckDB 1.2.0 reads a compressed file twice
            folders = [part for part in Path(file).parts[:-1] if "=" in part]
            copy = Path(folder, *folders, "log.json" if duckdb.__version__ == "1.2.0" else "log.json.zst")
            copy.parent.mkdir(parents=True, exist_ok=True)
            self.con.execute(f"COPY (SELECT line FROM {lines} WHERE good) TO {literal(str(copy))} {ONE_PER_LINE}")
            files.append(glob.escape(str(copy)))
        if error is None:
            return None, ""
        if not events:
            raise error
        skipped = f"{broken:,} lines that are not valid JSON, the first is" if broken > 1 else "1 line that is not valid JSON:"
        return JsonLog(self.con, files, self.sample_size), f"skipped {skipped} {first}"

    def _told(self, columns: Columns) -> str:
        """The files as a table in SQL, with these columns."""
        dates = []
        if any(re.search(DATE, ctype) for ctype in columns.values()) and self._has_other_dates():
            dates = [_iso(name, ctype) for name, ctype in columns.items() if ctype in FORMATS]
            columns = {name: _replace(DATE, "VARCHAR", ctype) for name, ctype in columns.items()}
        types = ", ".join(f"{literal(name)}: {literal(ctype)}" for name, ctype in columns.items())
        table = f"read_json({self.files}, records = true, columns = {{{types}}})"
        return f"(SELECT * REPLACE ({', '.join(dates)}) FROM {table})" if dates else table

    def file_list(self, times: int = 1) -> str:
        return f"[{', '.join([literal(p) for p in self.paths] * times)}]"

    @cached_property
    def each_file(self) -> list[str]:
        return [file for path in self.paths for (file,) in self.con.execute("SELECT file FROM glob(?)", [path]).fetchall()]

    @cached_property
    def _events(self) -> list[str]:
        """The events that the columns come from, in one or more parts."""
        if self.sample_size is None:
            return [f"read_json_objects({self.files})"]
        return [f"(SELECT json FROM read_json_objects({literal(glob.escape(file))}, format = 'auto') LIMIT {self.sample_size})" for file in self.each_file]

    @cached_property
    def _keys(self) -> set[str]:
        """The keys of these events."""
        return {key for part in self._events for (key,) in self.con.execute(f"SELECT DISTINCT unnest(json_keys(json)) FROM {part}").fetchall()}

    def _keys_per_byte(self) -> float:
        """The number of different keys, also in nested objects, for each byte of an average
        event. DuckDB needs about 5 ns for each key and event."""
        keys = r"""regexp_extract_all(CAST(json AS VARCHAR), '"([^"\\]*)"\s*:', 1)"""
        events = f"SELECT {keys} AS keys, strlen(CAST(json AS VARCHAR)) AS bytes FROM read_json_objects({self.files})"
        keys_of_events = f"SELECT unnest(keys) AS key, generate_subscripts(keys, 1) AS i, bytes FROM ({events})"
        average = "sum(bytes) FILTER (i = 1) / count(*) FILTER (i = 1)"
        row = self.con.execute(f"SELECT count(DISTINCT key) / ({average}) FROM ({keys_of_events})").fetchone()
        return float(row[0] or 0) if row else 0.0

    def _detect(self, files: str, sample_size: int, options: str = "") -> Columns:
        """The columns that DuckDB detects in the first events of each file, or in all events (-1)."""
        query = f"DESCRIBE SELECT * FROM read_json({files}, union_by_name = true, hive_partitioning = false, sample_size = {sample_size}{options}"
        try:
            found = self.con.execute(f"{query})").fetchall()
        except duckdb.NotImplementedException:  # keys of a nested object that differ only in case: use the first
            found = self.con.execute(f"{query}, ignore_errors = true)").fetchall()
        except duckdb.BinderException:  # before DuckDB 2, an empty key is the column C0, C1, ..., but there is such a key
            return {"json": "JSON"}
        return {str(name): str(ctype) for name, ctype, *_ in found}

    def _detect_all(self, files: str, sampled: Columns) -> Columns:
        """The columns of all events. DuckDB reads an object with many different keys as a map,
        and a log with many kinds of events into one column of maps. That must not happen only
        because of later events: rules would find less."""
        sample_size = self.sample_size or -1
        if "1.2" <= duckdb.__version__ < "1.4" and len(self.each_file) > 1:  # it leaves out some of the last files in the list
            files = files.replace(self.file_list(), self.file_list(2))
        maps = set() if self._is_one_column(sampled) else {name for name, ctype in sampled.items() if "MAP(" in ctype}
        columns = self._detect(files, sample_size) if maps else {}
        if maps and all(name in maps for name, ctype in columns.items() if "MAP(" in ctype):
            return columns
        return {name: columns.get(name, ctype) if name in maps else ctype for name, ctype in self._detect(files, sample_size, NO_MAPS).items()}

    def _is_one_column(self, columns: Columns) -> bool:
        """Whether DuckDB reads each event as a whole, into a column ``json``."""
        return list(columns) == ["json"] and self._keys != {"json"}

    def _needs_copy(self, columns: Columns) -> bool:
        """DuckDB 2 reads a log into one column if any event has an empty key, because a STRUCT
        cannot have a field without a name. So it has to look at a copy without that key."""
        return self._is_one_column(columns) and "" in self._keys

    def _readable(self, columns: Columns) -> Columns:
        """The columns as DuckDB can be told them. Empty if that is not possible."""
        if self._needs_copy(columns):
            with tempfile.TemporaryDirectory(prefix="sigmaduck-") as folder:
                files = self._copy_without_empty_key(folder)
                self._keys.remove("")
                columns = self._detect_all(files, self._detect(files, SAMPLE_SIZE))
        if self._is_one_column(columns):
            return {}  # too many different keys, or an event that is not an object
        # Not in the result: names that SQL cannot refer to, and keys that differ only in case from
        # one before them. DuckDB calls such a column ``user_1``, but reads the key of the name given.
        return {name: self._readable_type(ctype) for name, ctype in columns.items() if name in self._keys and quotable(name)}

    def _readable_type(self, ctype: str) -> str:
        ctype = _replace('"NULL"', "JSON", ctype)
        try:
            self.con.sqltype(ctype)
        except duckdb.Error:  # an object with a NUL character in a key, or before DuckDB 2 with an empty key
            return "JSON"
        return ctype

    def _copy_without_empty_key(self, folder: str) -> str:
        event = "CASE WHEN list_contains(json_keys(json), '') THEN json_merge_patch(json, '{\"\": null}') ELSE json(json) END"
        copies = [literal(str(Path(folder, f"{i}.json.zst"))) for i in range(len(self._events))]
        for part, copy in zip(self._events, copies, strict=True):
            self.con.execute(f"COPY (SELECT CAST({event} AS VARCHAR) FROM {part}) TO {copy} {ONE_PER_LINE}")
        return f"[{', '.join(copies)}], format = 'newline_delimited'"

    def _has_other_dates(self) -> bool:
        found = "WHERE regexp_matches(CAST(json AS VARCHAR), ?) LIMIT 1"
        return any(self.con.execute(f"SELECT 1 FROM {part} {found}", [OTHER_DATES]).fetchone() for part in self._events)


def _iso(name: str, ctype: str) -> str:
    """The text of a column with its dates in ISO 8601, which rules with a time window can read."""
    column = quote_ident(name)
    return f"coalesce(CAST(CAST(try_strptime({column}, {FORMATS[ctype]}) AS {ctype}) AS VARCHAR), {column}) AS {column}"


def _replace(kind: str, by: str, ctype: str) -> str:
    """Replace a type, also inside another type, but not in the names of the fields there."""
    return re.sub(rf'({kind})(?=[\[,)]|$)|"(?:[^"]|"")*"', lambda m: by if m[1] else m[0], ctype)
