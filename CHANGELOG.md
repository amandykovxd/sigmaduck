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

### Fixed
- NUL characters in the human-readable (inlined) SQL.
