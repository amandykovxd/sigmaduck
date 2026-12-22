# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/); versions follow
[Semantic Versioning](https://semver.org/).

## [Unreleased]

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

### Changed
- `coverage` reports `near` aggregations as `aggregation:near`; other aggregations are
  no longer unsupported.

### Fixed
- NUL characters in the human-readable (inlined) SQL.
- `hunt` output was mixed with DuckDB's progress bar when a query took more than 2
  seconds and the matches went to stdout, which broke some JSON lines.
