# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/); versions follow
[Semantic Versioning](https://semver.org/).

## [Unreleased]

## [0.1.0] - 2026-12-23

### Added
- Sigma rule loader (YAML to typed model) and a hand-written condition parser
  (`and`/`or`/`not`, parentheses, `1 of`/`all of`/`N of` patterns, `them`).
- Compiler to DuckDB SQL with bound parameters. Supported modifiers: `contains`,
  `startswith`, `endswith`, `all`, `cased`, `neq`, `exists`, `windash`, `re` (+ `i`, `m`,
  `s`), `base64`, `base64offset`, `utf16le`/`wide`/`utf16be`/`utf16`, `cidr` (IPv4 and
  IPv6), `gt`/`gte`/`lt`/`lte`, `fieldref`, `expand` (with placeholder values from a
  mapping), `minute`/`hour`/`day`/`week`/`month`/`year`.
- Field-mapping / log-source YAML config and a built-in `windows` mapping.
- CLI: `sigmaduck compile`, `hunt`, `coverage`, `mappings`.
- Coverage and regression checks against a pinned SigmaHQ commit, in CI.
- ORed string matches on one column are compiled to one RE2 alternation.
- Benchmark script with a synthetic Parquet dataset, and `batch_width.py` to measure
  the cost of wide batches (#9).
- `hunt` groups rules by log source and checks each source condition once per row
  before evaluating the rules (#8). Same matches; output is now ordered by log source.
  `--no-prefilter` keeps the old behaviour.
- Legacy aggregations (#10): `search | count() > n`, `count(field) by group > n`,
  `sum`/`min`/`max`/`avg`, the operators `>` `>=` `<` `<=` `=` `==`, and `timeframe` as
  fixed time windows. Each rule compiles to one `GROUP BY` query; `hunt` writes one JSON
  line per group and window. Mappings take a `timestamp:` column (`TimeCreated` in
  `windows`), and `compile` and `hunt` a `--timestamp` option. On the pinned SigmaHQ
  commit, 73 of the 87 rules in `unsupported/` now run (27 before).
- Correlation rules (#11), version 2.1.0 of the specification: `event_count`,
  `value_count`, `temporal` and `temporal_ordered` with `group-by`, `timespan`, all
  `condition` operators, `aliases` and `generate`, and correlations of correlations. Time
  windows slide. `hunt` writes one JSON line per match with the group, the window and the
  counts. The metric types (`value_sum`, `value_avg`, `value_percentile`) are reported as
  unsupported.
- Files with several rules (`---`), and references between rules by name or id. The new
  `--library` option of `compile` and `hunt` adds rules that correlations can refer to
  without running them.
- `hunt` prints a warning if no rule found the columns it needs, with the columns in the
  data ([#32](https://github.com/amandykovxd/sigmaduck/pull/32)).
- `--sample-size N` for `hunt` and `compile` takes the columns of JSON logs from the first N
  events of each file. That is faster on large logs, but misses fields that appear later.
  `hunt` prints a warning if rules need other columns.

### Changed
- `coverage` reports `near` aggregations as `aggregation:near`; other aggregations are
  no longer unsupported.
- `coverage` counts rules instead of files, and correlation rules separately.
- Rules that a correlation refers to are not reported on their own, unless it says
  `generate: true`. The summary of `hunt` counts them.
- `hunt` lists rules with errors on stderr, with the file and the reason. Before, that
  needed `-v`.
- `hunt` writes times with a time zone in UTC with the offset, `2026-12-01T09:00:00+00:00`,
  and rules see them in UTC. Before, both depended on the time zone of the machine, for
  example `2026-12-01T14:00:00+05:00`. The Python API returns `datetime` values in UTC.

### Fixed
- NUL characters in the human-readable (inlined) SQL.
- `hunt` output was mixed with DuckDB's progress bar when a query took more than 2
  seconds and the matches went to stdout, which broke some JSON lines.
- `compile` prints text from a rule, such as its title, on one line of the SQL comment. A
  title with a line break could add SQL to the output.
- An impossible date in a rule file, or a `timeframe` too long for DuckDB, ended `hunt`
  with an exception. Now it is an error of that rule.
- A regular expression that DuckDB rejects (its engine RE2 has no lookaround and no
  backreferences) ended `hunt` with an exception, and the other rules did not run. Now it
  is an error of that rule, or of the correlation that refers to it (#22). `compile`
  reports it as well, instead of printing SQL that cannot run.
- An event with a time close to the first or last one that DuckDB can store ended `hunt`
  with an exception if a rule had a `timeframe`. Events outside the years 1 to 9999 are
  now left out, as in correlations.
- `hunt` ended with "Required module 'pytz' failed to import" at the first match in data
  with such times, with every DuckDB version before 2.0.1 (#25). Fixed in
  [#28](https://github.com/amandykovxd/sigmaduck/pull/28), thanks to
  [@jay23606](https://github.com/jay23606).
- Some values in a rule ended `hunt` with an exception, and the other rules did not run
  (#26): an integer outside 128 bits, an emoji as JSON escapes it (`"\ud83d\ude00"`), a
  name with a NUL character, hundreds of nested parentheses, or simply a number if the
  column holds lists of numbers. The emoji and the number now work, and a value that
  cannot work is an error of that rule. Fixed in
  [#29](https://github.com/amandykovxd/sigmaduck/pull/29), thanks to
  [@jay23606](https://github.com/jay23606).
- A rule file that is not in UTF-8, or with a YAML tag that does not fit its value
  (`!!bool x`), ended `hunt` with an exception. Now only that file is left out, and files in
  UTF-16, as PowerShell writes them, are read.
- With DuckDB 2, a single event with an empty key, like `{"": 1, "EventID": 4688}`, put all
  events of a JSON log into one column `json`. `hunt` then skipped the rules and found
  nothing ([#31](https://github.com/amandykovxd/sigmaduck/issues/31)). Now such a log has
  its usual columns. Fixed in [#32](https://github.com/amandykovxd/sigmaduck/pull/32).
- A field that first appears after 20,480 events of a JSON log was not found, and `hunt`
  skipped the rules that need it without a word
  ([#33](https://github.com/amandykovxd/sigmaduck/issues/33)). With DuckDB 2, a field that is
  null in all these events stayed null, and a value of another type than before, such as text
  in place of an empty list, ended `hunt` with an exception. DuckDB 1.2 and 1.3 did not even
  look at all files of a log. Now the columns come from all events, which takes about 2.4 s
  per GB before the first rule runs.
- `hunt` found nothing in a JSON log with hundreds of different fields, because DuckDB read it
  into one column `json`. Now it has its usual columns.
- One line that is not valid JSON, such as a last line that was cut off, ended `hunt` with an
  error, and an event with the same key twice with an exception
  ([#35](https://github.com/amandykovxd/sigmaduck/issues/35)). Now such lines are skipped,
  with a warning that says how many there are and where the first one is, and only the first
  value of a key counts. `compile --data` and `Dataset` do the same. A file without any valid
  line is still an error.
- sigmaduck needs DuckDB 1.2.1 or later. On Linux, DuckDB 1.1 can hang on a correlation of
  correlations, 1.1.0 and 1.1.1 can crash on an event with the same key twice, and 1.2.0 reads
  large compressed JSON files twice, so every match in them came twice.

[Unreleased]: https://github.com/amandykovxd/sigmaduck/compare/v0.1.0...HEAD
[0.1.0]: https://github.com/amandykovxd/sigmaduck/releases/tag/v0.1.0
