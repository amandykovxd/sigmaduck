# sigmaduck

[![CI](https://github.com/amandykovxd/sigmaduck/actions/workflows/ci.yml/badge.svg)](https://github.com/amandykovxd/sigmaduck/actions/workflows/ci.yml)

Compile [Sigma](https://github.com/SigmaHQ/sigma) detection rules to DuckDB SQL and run
them over JSONL / Parquet log files: detection-as-code for batch hunting over logs you
already have on disk or in object storage, with no SIEM involved.

```sh
sigmaduck hunt --rules sigma/rules/windows --data 'logs/2026-12-*/*.parquet' --mapping windows > matches.jsonl
```

Status: **early (pre-0.1)**. The compiler, CLI and tests work; the interfaces may still
change. Not published on PyPI. Install from source (see below).

## Why

Sigma rules usually reach logs through a SIEM: a backend turns them into that SIEM's
query language. Often, though, the logs are just files: an incident-response
collection, an export from a data lake, a few weeks of EVTX converted to Parquet. DuckDB
reads those formats directly, runs on a laptop, and is a good engine for columnar batch
scans. sigmaduck is the missing piece in between: a Sigma-to-DuckDB-SQL compiler that
knows the details of Sigma semantics (escaping, case-insensitivity, null handling,
modifiers) and is tested for them.

### How this relates to pySigma

[pySigma](https://github.com/SigmaHQ/pySigma) is the reference Sigma toolchain, with
processing pipelines and many backends. sigmaduck does not use it. It has its own
parser and condition grammar because it targets one engine and does things specific to
it: it compiles against the actual schema of the data (column types, STRUCT fields,
columns that don't exist), turns value lists into RE2 alternations, and runs many
rules per scan. It is much smaller than pySigma and supports fewer things: no
processing-pipeline language, no Sigma filters, no other backends. If you need a SIEM
query, use pySigma.

## Architecture

```mermaid
flowchart LR
    R[Sigma rule YAML] --> L[rule.py<br/>typed model]
    L --> C[condition.py<br/>recursive-descent parser]
    M[mapping YAML<br/>log sources + fields] --> K
    L --> K[compiler.py<br/>modifiers to boolean tree<br/>constant folding, regex merging]
    C --> K
    L --> CR[correlation.py<br/>references between rules]
    CR --> CS[correlation_sql.py<br/>time windows]
    K --> CS
    D[(JSONL / Parquet<br/>files or globs)] --> V[engine.Dataset<br/>DuckDB view + schema]
    V -- column types,<br/>missing columns --> K
    K --> S[SQL text + bound params]
    CS --> S
    S --> H[engine.hunt<br/>N rules per scan]
    V --> H
    H --> O[JSONL matches / table]
```

- **`rule.py`** loads YAML into `AllOf` (maps), `AnyOf` (lists) and `DetectionItem`
  (`field|mod1|mod2: values`). Values stay raw until the modifiers say what they are.
- **`condition.py`** is a hand-written recursive-descent parser with the spec's
  precedence (`or` < `and` < `not` < `x of` < parentheses). An aggregation after `|`
  (`count(x) by y > 3`) is parsed separately.
- **`compiler.py`** applies modifiers in order and builds a small boolean tree, folds
  constants (a missing column is `FALSE`), merges ORed string matches on one column into
  one regex, and pretty-prints SQL. All values become `Param`s, rendered as `?`.
- **`mapping.py`** chooses, for a rule's `logsource`, the extra conditions (e.g.
  `Channel` + `EventID`) and the column names. If several entries match (Sysmon EID 1 and
  Security 4688 both provide `process_creation`), the rule is compiled once per entry
  and the results are ORed.
- **`correlation.py`** loads correlation rules and files with several rules, and finds the
  rules that a correlation refers to. **`correlation_sql.py`** turns the compiled rules and
  the correlation into one query with window functions.
- **`engine.py`** creates a DuckDB view over the files (`union_by_name`), answers the
  compiler's schema questions and runs the rules: event rules several per scan,
  aggregation and correlation rules one query each.

## Install

```sh
git clone https://github.com/amandykovxd/sigmaduck && cd sigmaduck
python -m venv .venv && . .venv/bin/activate   # Python >= 3.10
pip install -e .                               # dependencies: duckdb (1.1.3 or later, not 1.2.0), PyYAML
```

## Usage

These outputs come from the files in [`examples/`](examples/): eight hand-written rules
(one of them an aggregation, one a correlation of three more) and 24 Windows events.
`tests/test_examples.py` pins the same results.

### `compile`: print the SQL

```text
$ sigmaduck compile -m windows examples/rules/proc_encoded_powershell.yml
-- PowerShell With Encoded Command (6f3f1c1e-7d0a-4c55-9b1e-1a2b3c4d5e01)
SELECT *
FROM "events"
WHERE (
  (
    coalesce("Channel" ILIKE 'Microsoft-Windows-Sysmon/Operational' ESCAPE '\', FALSE)
    AND coalesce("EventID" ILIKE '1' ESCAPE '\', FALSE)
    AND (
      coalesce(regexp_matches("Image", '(?is)(?:\\powershell\.exe$|\\pwsh\.exe$)'), FALSE)
      OR coalesce("OriginalFileName" ILIKE 'PowerShell.EXE' ESCAPE '\', FALSE)
    )
    AND coalesce(
      (
        regexp_matches("CommandLine", '(?is)(?: \-enc | \/enc | –enc | —enc | ―enc )')
        OR regexp_matches("CommandLine", '(?is)(?: \-EncodedCommand | \/EncodedCommand | –EncodedCommand | —EncodedCommand | ―EncodedCommand )')
      ),
      FALSE
    )
  )
  OR (
    coalesce("Channel" ILIKE 'Security' ESCAPE '\', FALSE)
    AND coalesce("EventID" ILIKE '4688' ESCAPE '\', FALSE)
    AND (
      coalesce(regexp_matches("NewProcessName", '(?is)(?:\\powershell\.exe$|\\pwsh\.exe$)'), FALSE)
      OR coalesce("OriginalFileName" ILIKE 'PowerShell.EXE' ESCAPE '\', FALSE)
    )
    AND coalesce(
      ...same CommandLine test...
    )
  )
);
```

(The last block is shortened here.) Without `--data`, every column is assumed to be
VARCHAR, so `EventID` is compared as text. With `--data logs.parquet` the compiler uses
the real types (`"EventID" = 1`) and reports columns the data doesn't have. `--params`
prints `?` placeholders and a JSON list of parameters, which is what `hunt` executes. A
correlation is one query; the rules it refers to are not printed on their own.

### `hunt`: run rules over files

```text
$ sigmaduck hunt -r examples/rules -d examples/data/events.jsonl -m windows -f table
[sigmaduck] 8 rules run in 5 queries, 11 matches, 0.03s; only used by correlations 3, skipped 0, unsupported 0, errors 0, unparseable files 0
 matches  level         rule                                               id
       2  high          Office Application Spawning A Shell                6f3f1c1e-7d0a-4c55-9b1e-1a2b3c4d5e03
       2  medium        Outbound Connection From Script Host To Public IP  6f3f1c1e-7d0a-4c55-9b1e-1a2b3c4d5e04
       2  high          PowerShell With Encoded Command                    6f3f1c1e-7d0a-4c55-9b1e-1a2b3c4d5e01
       1  high          Certutil Used To Download A File                   6f3f1c1e-7d0a-4c55-9b1e-1a2b3c4d5e06
       1  medium        Failed Logons For Many Accounts From One Source    6f3f1c1e-7d0a-4c55-9b1e-1a2b3c4d5e07
       1  critical      LSASS Memory Dump Via Comsvcs MiniDump             6f3f1c1e-7d0a-4c55-9b1e-1a2b3c4d5e02
       1  high          Password Spraying Followed By A Logon              6f3f1c1e-7d0a-4c55-9b1e-1a2b3c4d5e0b
       1  medium        Run Key Pointing To User-Writable Folder           6f3f1c1e-7d0a-4c55-9b1e-1a2b3c4d5e05
```

One query per log source for the event rules (process creation, network connection,
registry), plus one for the aggregation rule and one for the correlation. For these two,
"matches" are groups, not events.

The default output is one JSON line per (event, rule) match:

```text
$ sigmaduck hunt -r examples/rules -d examples/data/events.jsonl -m windows --level critical 2>/dev/null
{"rule": {"id": "6f3f1c1e-7d0a-4c55-9b1e-1a2b3c4d5e02", "title": "LSASS Memory Dump Via Comsvcs MiniDump", "level": "critical"}, "event": {"Channel": "Microsoft-Windows-Sysmon/Operational", "EventID": 1, "UtcTime": "2026-12-01T09:12:44.870000", "Image": "C:\\Windows\\System32\\rundll32.exe", "OriginalFileName": "RUNDLL32.EXE", "CommandLine": "rundll32.exe C:\\Windows\\System32\\comsvcs.dll, MiniDump 624 C:\\Users\\Public\\l.dmp full", ... }}
```

(Shortened; the real line includes every column, `null` where the event has no value.)

Times with a time zone are written in UTC with the offset, `2026-12-01T09:00:00+00:00`,
whatever the time zone of the machine, and rules see them in UTC too. Times without one get
no offset. In JSONL files, DuckDB decides which is which: version 2 reads ISO 8601 text with
`Z` or an offset as a time with a time zone, version 1 leaves it as text or converts it to
UTC and drops the offset, depending on the release and the format.

An aggregation rule reports one line per group and time window instead, after the
event matches:

```text
$ sigmaduck hunt -r examples/rules/sec_failed_logons_many_accounts_one_source.yml -d examples/data/events.jsonl -m windows 2>/dev/null
{"rule": {"id": "6f3f1c1e-7d0a-4c55-9b1e-1a2b3c4d5e07", "title": "Failed Logons For Many Accounts From One Source", "level": "medium"}, "aggregation": {"condition": "count(TargetUserName) by IpAddress > 3", "group": {"IpAddress": "10.20.4.99"}, "window_start": "2026-12-01T09:40:00", "window_end": "2026-12-01T09:45:00", "value": 4, "event_count": 5}}
```

`value` is what the condition compared (here: 4 different accounts), `event_count` the
number of matching events in the group. Without `timeframe` the window fields are
`null`, without `by` the group is `{}`.

A correlation rule reports one line per match (see [Correlation rules](#correlation-rules)):

```text
$ sigmaduck hunt -r examples/rules/sec_password_spraying_then_logon.yml -d examples/data/events.jsonl -m windows 2>/dev/null
{"rule": {"id": "6f3f1c1e-7d0a-4c55-9b1e-1a2b3c4d5e0b", "title": "Password Spraying Followed By A Logon", "level": "high"}, "correlation": {"condition": "temporal_ordered(password_spraying, network_logon) by IpAddress within 15m", "group": {"IpAddress": "10.20.4.99"}, "window_start": "2026-12-01T09:41:40.250000", "window_end": "2026-12-01T09:43:02.700000", "value": 2, "event_count": 3, "events_by_rule": {"password_spraying": 2, "network_logon": 1}}}
```

`--data` accepts globs and can be repeated. `-v` lists rules that were skipped and why
(log source not in the mapping, unsupported feature, every referenced column missing).
If no rule found the columns it needs, `hunt` prints a warning with the columns in the data.
A rule with an error, for example a regular expression that DuckDB rejects, is always
listed, and all other rules still run.

JSON logs are read once before the first rule runs, because a field can appear for the first
time in the last event. That took 4.2 s for 1.7 GB with 3 threads on the machine of the
[benchmark](#benchmark), about 2.4 s per GB
(`python benchmarks/correlation.py --events 3000000 --format jsonl --threads 3`), and takes
longer if a log has hundreds of different fields. `--sample-size 20480` looks only at the first
20,480 events of each file, as DuckDB does on its own. Rules that need a later field are then
skipped or find less, with a warning. That is the default for a log with so many different
keys, for example ids, that it would take more than about 10 s per GB to read them all.

Lines that are not valid JSON, for example a last line that was cut off, are skipped, with a
warning that says how many there are and where the first one is. To read the rest of such a
file, sigmaduck writes a temporary compressed copy without them.

### `coverage`: what compiles, what doesn't, and why

```text
$ sigmaduck coverage -r .sigmahq/rules-emerging-threats
472/474 rules OK (99.58%)
  unsupported  2
  invalid      0
  sql-error    0
reasons:
      2  modifier:expand
```

"OK" means that the rule parsed and compiled, DuckDB's RE2 accepted every regex, and
the SQL ran on a one-row table that has every referenced column. It does **not** mean
the rule matches the same events as other backends would; the regression samples
below are the evidence for that.

### Python API

```python
from sigmaduck import Compiler, load_mapping, load_rule
from sigmaduck.engine import Dataset

ds = Dataset(["logs/*.parquet"])
compiled = Compiler(load_mapping("windows"), schema=ds).compile(load_rule("rule.yml"))
q = compiled.query(ds.view)
rows = ds.con.execute(q.text(), q.params()).fetchall()  # values are bound parameters
```

Correlations need the rules they refer to, so rules are loaded and run together:

```python
from sigmaduck.engine import hunt, load_rules

rules, failures = load_rules(["rules/"])  # files and directories
result = hunt(
    ds,
    rules,
    load_mapping("windows"),
    load_failures=failures,
    on_match=lambda m: print(m.rule.title, m.event),
    on_correlation=lambda m: print(m.rule.title, m.group, m.window_start, m.window_end, m.value),
)
```

## Results against SigmaHQ

Measured against SigmaHQ/sigma at commit
[`97a340d`](https://github.com/SigmaHQ/sigma/tree/97a340da810a1dc0a0f937caf462c912a9923528)
(master, 2026-12-10), pinned in `scripts/fetch_sigmahq.sh`. CI re-runs both checks on every push
(job `sigmahq`, results in the job summary).

**Coverage** (compile + execute in DuckDB, identity mapping):

| directory | OK / total | not OK |
|---|---:|---|
| `rules/` | 3163 / 3163 (100%) | none |
| `rules-emerging-threats/` | 472 / 474 | 2 use `\|expand` placeholders |
| `rules-threat-hunting/` | 141 / 141 | |
| `rules-compliance/` | 3 / 3 | |
| `rules-placeholder/` | 1 / 25 | `\|expand`: works once placeholder values are given in a mapping |
| all of the above | 3780 / 3806 (99.3%) | 26 × `expand` |

The `unsupported/` and `deprecated/` folders aren't in the table. `unsupported/` is where
SigmaHQ keeps rules its own converters can't handle, mostly legacy aggregations
(`| count() by x > n`). With aggregation support, 73 / 87 of them run (27 / 87 before):
all 46 `count` and `sum` rules now pass. The 14 left are 7 `near` aggregations,
4 conditions that are not valid Sigma and 3 rules in several parts (`action: global`).
With the `windows` mapping instead of the identity mapping it is 45 / 87: 28 of these
rules are for DNS, firewall, web server, Zeek, Linux or cloud logs, which that mapping
does not cover. `deprecated/` is 171 / 174.

**Correlation rules.** The pinned commit has none, in any folder (a test in
`tests/test_sigmahq.py` checks this), so there is no coverage to report for them yet.
`coverage` counts them separately as soon as there are any.

**Regression samples.** SigmaHQ includes real event samples for 474 rules
(`regression_data/`: an EVTX file plus a JSON rendering, and the expected number of
matches). `scripts/sigmahq_regression.py` flattens each JSON sample to one row per event
(EventData fields plus `EventID`, `Channel`, `Provider_Name`, `Computer`), loads it with
DuckDB and runs the rule with the `windows` mapping, so log-source conditions are part
of the test:

- 472 / 474 produce exactly the expected match count.
- 2 / 474 produce *more* matches than `match_count` (2 instead of 1). In both, the
  sample contains two events that each satisfy the rule; I checked the EVTX files with
  python-evtx. SigmaHQ's own runner reports this case as a warning, not an error.

These samples only test positive matches. As an extra check, all 2,671 rules that
apply to the combined 510 sample events were run against all of them: every sample was
still matched by its own rule, and there were 487 matches on other rules' samples.
These are mostly broad rules such as "Non Interactive PowerShell Process Spawned".
I spot-checked them but did not review all of them.

## Benchmark

Run with `python benchmarks/bench.py --events 10000000 --rules .sigmahq/rules/windows --repeat 2`
on **Apple M4 (10 cores), 16 GiB RAM, macOS (Darwin 27.3), Python 3.12.13, DuckDB 2.0.1**.
The data is 10,000,000 synthetic Sysmon/Security-like events, 90 MiB of zstd Parquet,
generated by the script. 1,432 of the 2,426 SigmaHQ `rules/windows` rules apply to its
schema and log sources. The rest are skipped because their log source isn't in the data
or every column they reference is missing. The two full runs alternated and each row is
the best of 2. Other work was running on the machine at the same time (load average
5–9), so treat the absolute times as rough; the two full runs saw the same load.

| run | rules | wall time | rules/s | rule × event evaluations/s | matches |
|---|---:|---:|---:|---:|---:|
| `hunt`, batch mode (10 rules/scan), all runnable rules, `--no-prefilter` | 1,432 | 199.0 s | 7.2 | 72 M | 5,125,249 |
| `hunt`, batch mode (10 rules/scan), all runnable rules, pre-filtered by log source (default) | 1,432 | 146.1 s | 9.8 | 98 M | 5,125,249 |
| batch mode, first 50 rules | 50 | 0.32 s | 158 | 1,581 M | 0 |
| one query per rule, same 50 rules | 50 | 0.92 s | 54 | 545 M | 0 |

How to read these numbers:

- Times are end to end: compile against the schema, DuckDB execution, and converting every
  matched row to a Python dict. The synthetic data uses a small vocabulary, so a few broad
  rules match millions of events (5.1 M matches in total). Turning those rows into Python
  objects is part of every full-run time above. Real data with fewer hits will behave differently.
- Pre-filtering by log source (issue #8) cut the full run by 27% (199 s to 146 s) with
  the same 5,125,249 matches. Batch mode groups rules by their mapping's log-source
  condition (for example 1,098 of these rules are `process_creation`, mapped to Sysmon
  EID 1 and Security 4688) and each scan checks `Channel` / `EventID` once per row
  instead of once per rule. On 1 M events (`--events 1000000 --repeat 3`, same machine)
  it was 19.6 s without and 15.0 s with pre-filtering, 512,802 matches both times.
- Merging value lists into one RE2 regex was the largest single gain: on 1 M events the
  same full run took 326 s with separate `ILIKE`s and 88 s with merged regexes (250
  rules per scan in both cases; both runs found the same 512,802 matches).
- Putting many rules in one scan did **not** help much, because evaluation, not I/O, is
  the bottleneck. On 1 M events (before pre-filtering), 10 rules per scan took 32.7 s,
  one query per rule took 38.6 s, and wider batches got steadily slower (250 per scan:
  88 s). The default is 10. Why wider batches lose is explained below.
- No other engine was benchmarked for comparison.

### Why wide batches are slower (issue #9)

Each batch query has two parts: a `WHERE` that is the OR of the batch's rules, and a hit
list with one `CASE WHEN <rule> THEN i END` per rule, which records which rules matched a
row. The `WHERE` gets cheaper per rule as batches get wider (fewer scans
of the data). The hit list does not: DuckDB evaluates every rule of
the batch again on every row that passed the `WHERE`. So its cost is about
*rules per scan × rows that match at least one rule in the scan*. A few broad rules that
match many rows make every other rule in their batch run on those rows too, and the
wider the batch, the more rules that is.

`benchmarks/batch_width.py` measures this without fetching rows into Python: it runs all
runnable rules in pre-filtered batches, once counting only the rows that pass the `WHERE`
(DuckDB then drops the unused hit list), and once also summing the hit lists. Run with
`python benchmarks/batch_width.py --events 1000000 --rules .sigmahq/rules/windows --repeat 2`
on the machine above (1 M synthetic events, 1,432 rules in 35 log-source groups, best of
2, other work running at load 7–8). CPU is the process's user + system time.

| rules per scan | scans | rows passing a scan (summed) | `CASE WHEN` evaluations | filter only: wall / CPU | filter + hit list: wall / CPU |
|---:|---:|---:|---:|---:|---:|
| 1 | 1,432 | 512,802 | 0.5 M | 26.1 s / 177 s | 29.5 s / 203 s |
| 10 | 167 | 469,138 | 4.6 M | 15.4 s / 108 s | 15.9 s / 112 s |
| 100 | 47 | 443,394 | 40.6 M | 13.2 s / 94 s | 15.3 s / 108 s |
| 1,000 | 35 | 367,822 | 210.3 M | 11.9 s / 86 s | 18.9 s / 137 s |

All four found the same 512,802 hits. The filter alone keeps getting faster up to 1,000
rules per scan, but the hit list grows from 4.6 M to 210 M rule evaluations and eats the
gain. (The CPU use was not low in these runs; the earlier observation of low CPU with
wide batches did not reproduce.) Between 10 and 100 rules per scan the total is roughly
flat on this data, so the default stays at 10. Data with fewer broad matches would
favour wider batches; `--batch-size` lets you try.


## Matching semantics

| Sigma | SQL | notes |
|---|---|---|
| `field: value` | `"field" ILIKE ? ESCAPE '\'` | case-insensitive; `%` and `_` in values are escaped |
| `*`, `?` wildcards, `\*`, `\?`, `\\` | `%`, `_` / literal | escaping per spec; a lone `\` is literal |
| `\|contains` `\|startswith` `\|endswith` | wildcards added | |
| list of values | `OR`; with `\|all`, `AND` | 2+ ORed string matches on one column become `regexp_matches(col, '(?is)(?:a$\|b$)')` |
| `\|cased` | `LIKE` / `=` | |
| `\|re` (`\|i` `\|m` `\|s`) | `regexp_matches` (RE2, unanchored) | case-sensitive by default; RE2 has no lookaround/backreferences, a rule that uses them is an error |
| `null` / `''` | `IS NULL` / `= ''` | |
| `\|exists: true/false` | `IS NOT NULL` / `IS NULL` | a column absent from the data counts as not existing |
| numbers | `=` if the column is numeric, else text comparison | |
| any value, if the column holds lists | compared with the text of the list, `[80, 443]` | `field: 443` does not match, `field\|contains: 443` does |
| `\|gt` `\|gte` `\|lt` `\|lte` | numeric comparison, `TRY_CAST` for text columns | |
| `\|neq` | `NOT (...)` | events without the field count as "different" |
| `\|windash` | 5 dash variants (`-` `/` `–` `—` `―`) at word starts | same rule as pySigma |
| `\|base64` `\|base64offset` `\|utf16le/wide/utf16be/utf16` | encoded values | matched **case-sensitively** (base64 is case-sensitive); a deliberate deviation from "everything is case-insensitive" |
| `\|cidr` | IPv4: octet-prefix tests; IPv6: address text expanded in SQL, groups compared | no `inet` extension needed; text must be a plain address (no `::ffff:1.2.3.4`, no `%zone`) |
| `\|fieldref` (`\|contains` etc.) | column-to-column comparison | |
| `\|expand` | values from `placeholders:` in the mapping | unsupported without them |
| `\|minute` ... `\|year` | `date_part(..., TRY_CAST(col AS TIMESTAMP))` | in UTC if the time has a time zone |
| keyword lists | substring search over `keyword_fields`, or every VARCHAR column | `\|all` keywords may be found in different columns |
| `not selection` | | every detection item is `coalesce(..., FALSE)`, so a missing/NULL field doesn't match and `not` does |
| a field the data doesn't have | `FALSE` | reported by `compile --data` and `hunt -v` |

## Aggregations

Legacy Sigma aggregations (Sigma 1.0: `condition: search | function(field) by group op n`)
compile to one `GROUP BY` query that returns groups, not events:

| Sigma | SQL | notes |
|---|---|---|
| `\| count() > n` | `count(*)` | number of events |
| `\| count(field) > n` | `count(DISTINCT field)` | number of *different* values, as the spec says; NULL is not a value |
| `sum` `min` `max` `avg` `(field)` | `sum(TRY_CAST(field AS DOUBLE))` ... | text that isn't a number counts as NULL |
| `by group` | `GROUP BY group` | one field; events where it is NULL are left out |
| `>` `>=` `<` `<=` `=` `==` | `HAVING ...` | |
| `timeframe: 30s` / `5m` / `24h` / `7d` | `time_bucket(...)` | fixed windows, see below |
| `\| near ...` | | not supported |

- **Windows are fixed, not sliding.** `timeframe: 5m` cuts time into 5-minute windows
  counted from 1970-01-01 00:00 UTC (09:00-09:05, 09:05-09:10, ...), and each group is
  counted per window. Three events at 09:04 and three at 09:06 fall into different
  windows, so `count() > 4` does not fire. Day windows start at midnight UTC; `7d`
  windows start on Thursdays, since 1970-01-01 was one. A window includes its start
  and excludes its end. pySigma's Splunk backend uses the same kind of window for
  correlation rules (`bin _time span=...`).
- **Event time** comes from the mapping's `timestamp:` column (`TimeCreated` in the
  `windows` mapping) or from `--timestamp <column>` on `compile` and `hunt`. The column
  may be TIMESTAMP, TIMESTAMP WITH TIME ZONE, DATE or ISO 8601 text. Text with `Z` or an
  offset is converted to UTC; text without one is taken as UTC, whatever the machine's
  time zone. Events whose time is missing, unreadable or outside the years 1 to 9999 are
  left out. A rule with a `timeframe` but no timestamp column is reported as unsupported
  (`timeframe-without-timestamp`); a timestamp column that the data doesn't have skips it.
- **Groups use exact values**: `whoami` and `WHOAMI` are two groups, although the
  search part matches both. Without `by`, all matching events form one group.
- **Only groups that have events exist.** `count() by TaskName < 5` reports task names
  seen fewer than 5 times, not ones never seen, and no events means no output.
- With several log-source entries (Sysmon 1 and Security 4688 for `process_creation`),
  the group and the field are read from the columns of the entry each event matched.
  An event that matches two entries is counted once.
- `hunt` runs each aggregation rule as its own query, after the event rules. In batch
  mode the log-source pre-filter runs first, as for event rules.
- An aggregation inside a condition list (`condition: [a | count() > 5, b]`) is not
  supported.

## Correlation rules

A correlation rule relates events that other rules match: many failed logons of one user,
or password spraying followed by a logon. sigmaduck implements version 2.1.0 (2025-08-02)
of the [Sigma Correlation Rules Specification](https://github.com/SigmaHQ/sigma-specification/blob/v2.1.0/specification/sigma-correlation-rules-specification.md),
except for its metric types. Two of the four rules in
[`sec_password_spraying_then_logon.yml`](examples/rules/sec_password_spraying_then_logon.yml),
shortened:

```yaml
title: Password Spraying
name: password_spraying
correlation:
  type: value_count
  rules: [failed_logon]           # names of rules, here in the same file
  group-by: [IpAddress]
  timespan: 5m
  condition: {field: TargetUserName, gte: 4}
---
title: Password Spraying Followed By A Logon
correlation:
  type: temporal_ordered
  rules: [password_spraying, network_logon]
  group-by: [IpAddress]
  timespan: 15m
```

| attribute | meaning |
|---|---|
| `type: event_count` | number of events that match any of the rules; an event that matches several counts once |
| `type: value_count` | number of different values of `condition.field`; NULL is not a value. A list of fields counts combinations |
| `type: temporal` | number of rules that match something in the window, in any order; without a `condition`, all must |
| `type: temporal_ordered` | the same, in the order of the rules. Only for all rules: other conditions are not supported |
| `type: value_sum` `value_avg` `value_percentile` | not supported |
| `rules` | detection rules and other correlations, by `name` or `id` |
| `group-by` | any number of fields; without it, all events are one group |
| `timespan` | number and unit: `s` `m` `h` `d` |
| `condition` | `gt` `gte` `lt` `lte` `eq` `neq`; if there are several, all must hold. pySigma's boolean conditions (`rule_a and not rule_b`) are not supported |
| `aliases` | a name for fields that are called differently in the rules |
| `generate: true` | also report the rules it refers to on their own; by default only the correlation is reported |

The details that decide what matches:

- **Windows slide.** Events are in one window if the last is at most one `timespan` later
  than the first; exactly `5m` apart is still within `5m`. The specification asks for this
  where the backend allows it. The fixed windows of legacy aggregations can miss a burst
  that crosses a boundary.
- **A match is a period.** Windows that satisfy the condition and share an event are
  joined into one match, from its first to its last event. `value` is the highest count of
  a single window; `event_count` and `events_by_rule` count the events of the match.
- **Upper limits are checked on full windows**, into which no further event of the group
  fits. This applies to `lt`, `lte`, `eq`, `neq` and ranges: `lte: 2` would otherwise be
  true at the start of every burst. A window has at least one event, so a correlation
  cannot find that nothing happened. A condition that can never hold is an error.
- **Time** comes from the same column as for [aggregations](#aggregations). Events without
  a readable time are left out. Events with equal times are in the same windows, and
  `temporal_ordered` takes them as being in order, but one event is never two steps in a
  row.
- **Groups use exact values.** Events with NULL in a `group-by` field are left out. If the
  field is a number in one log source and text in another, it is compared as text.
- **A correlation of a correlation** uses the events at which the inner condition holds,
  looking back one inner `timespan`. In the example that is the failed logon for the fourth
  account and later ones for as long as there are four, so the match starts there and not
  at the first failure. (With an upper limit, it is the last event of a full window.) An
  outer `event_count` counts each inner match once, when its condition first held. In the
  outer `group-by`, a name that the inner one also groups by is that group; other names
  are fields of the event.
- **References** are looked up in the same file first, then in all rules given. If one is
  missing, ambiguous or circular, that correlation is an error and the other rules still
  run. `--library <path>` adds rules that correlations can refer to without running them,
  for example `hunt -r my_correlations --library sigma/rules`.

`hunt` runs one query per correlation, which reads the data once however many rules it is
built on. That is also what lets it count an event once if several rules match it. The
alternative is one scan per rule (a `UNION ALL`). For rules that each match few events, on
10 M events in Parquet and 1 M events in JSONL:

| rules | Parquet, scan per rule | Parquet, one scan | JSONL, scan per rule | JSONL, one scan |
|---:|---:|---:|---:|---:|
| 2 | 0.27 s | 0.43 s | 0.41 s | 0.26 s |
| 5 | 0.71 s | 0.76 s | 1.15 s | 0.32 s |
| 10 | 1.54 s | 1.25 s | 2.31 s | 0.40 s |
| 15 | 2.33 s | 1.70 s | 3.52 s | 0.46 s |

One scan is 1.6 to 7.7 times as fast on JSONL, which every scan has to parse again. On
Parquet it is slower for two rules and only faster from somewhere between 5 and 10. The
window functions took 0.01 s or less of these times. With a broad rule they are most of
the work: an `event_count` of all 4.6 M process creation events in the Parquet file by host
took 2.9 s, 2.5 s of it in the window functions. Best of 3 on the machine of the
[benchmark](#benchmark) above, with 3 DuckDB threads and other work running (load average 4):

```sh
python benchmarks/correlation.py --events 10000000 --threads 3
python benchmarks/correlation.py --events 1000000 --format jsonl --threads 3
```

## Supported features

| feature | status |
|---|---|
| detection maps, lists, keyword lists, `'\|all'` keywords | supported |
| conditions: `and` `or` `not` `()` `1 of` `all of` `any of` `N of` `them`, condition lists | supported |
| modifiers listed above | supported |
| placeholders (`\|expand`) | only with values in a mapping file |
| log-source mapping (conditions + field renames, STRUCT paths) | supported, YAML; one built-in `windows` mapping |
| legacy aggregations (`\| count() by x > n`), `timeframe` | supported: `count` `sum` `min` `max` `avg`, one `by` field, fixed time windows (see [Aggregations](#aggregations)); `near` is not |
| correlation rules | supported: `event_count` `value_count` `temporal` `temporal_ordered`, sliding time windows (see [Correlation rules](#correlation-rules)); `value_sum` `value_avg` `value_percentile` are not |
| several rules in one file (`---`) | supported |
| Sigma filters, rules in parts (`action: global`) | **not supported** (rejected) |
| pySigma processing pipelines | **not supported**; sigmaduck has its own simpler mapping format |
| other SQL engines | no; the SQL uses DuckDB functions |

## Limitations

- **Mappings are the weak spot.** Only the built-in `windows` mapping exists, for a
  flat layout (one column per EventData field, plus `Channel` and `EventID`). For 4688
  events only `Image` and `ParentImage` are renamed; Sysmon-only fields such as `User`,
  `IntegrityLevel` or hashes are not translated, so rules using them won't match 4688
  events. There are no mappings yet for ECS, OCSF, Linux auditd or cloud logs.
- **Unicode case-insensitivity** follows DuckDB `ILIKE` for single values and RE2 `(?i)`
  for merged lists. The two agree for ordinary letters including accented ones (tested),
  but may differ for unusual case pairs (e.g. `ſ`/`s`, final sigma).
- **`exists`** cannot tell a field that is missing from one that is `null`: in a columnar
  table both are NULL.
- Value types follow PyYAML (YAML 1.1), the same as pySigma: unquoted `0x17` is the
  number 23, unquoted `yes` is `true`. SigmaHQ rules quote such values.
- Keyword detections search columns, not a raw message, so a keyword split across two
  columns won't match.
- Only the positive regression samples check behaviour against SigmaHQ; there is no
  differential test against pySigma output yet.
- Performance work is basic (see benchmark): there is no rule de-duplication across
  rules and no parallelism beyond DuckDB's own. Each aggregation rule and each
  correlation scans the data once more.
- The windows of legacy aggregations are fixed, not sliding (see
  [Aggregations](#aggregations)), and a mapping has one timestamp column for all its log
  sources.
- DuckDB before 1.3 reads milliseconds in JSON files as microseconds (`40.250` as
  `40.000250`), so time windows can be off by up to a second there. Parquet files are not
  affected.
- Correlations have not been checked against SigmaHQ rules or samples, because there are
  none yet. The tests compare the SQL with a second implementation in Python, which has the
  same reading of the specification.

## Roadmap

Open items are tracked as [GitHub issues](https://github.com/amandykovxd/sigmaduck/issues):
more built-in mappings (ECS, flat Winlogbeat, auditd), Parquet output for matches, and a
differential test against pySigma.

## Further reading

- [Compiling 99.3% of SigmaHQ to DuckDB SQL](docs/blog/2026-12-21-compiling-sigmahq-to-duckdb-sql.md): how rules map to SQL, the regression samples, the pre-filter and batch-width measurements, and aggregation windows.

## Development

See [CONTRIBUTING.md](CONTRIBUTING.md). Short version: `pip install -e ".[dev]"`, then
`pytest`, `ruff check .`, `mypy`.

## License

MIT, see [LICENSE](LICENSE). Sigma rules are not included. The SigmaHQ rules used in
CI are fetched at test time and are under the
[Detection Rule License](https://github.com/SigmaHQ/Detection-Rule-License).
