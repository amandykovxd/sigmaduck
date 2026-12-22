# Compiling 99.3% of SigmaHQ to DuckDB SQL

*2026-12-21, amandykovxd*

Most Sigma rules reach logs through a SIEM. A lot of the logs I actually look at are
not in a SIEM, though. They are files: an incident-response collection, an export from
a data lake, a few weeks of EVTX converted to Parquet. DuckDB reads those directly and
runs on a laptop, so I wrote [sigmaduck](https://github.com/amandykovxd/sigmaduck), a
compiler from Sigma rules to DuckDB SQL, plus a small runner that hunts over JSONL and
Parquet.

This is a write-up of how it works and what I measured. Everything below comes from
the repository: real compiler output, the test suite, and benchmark runs whose setup is
recorded in the README.

## What "99.3%" means

At SigmaHQ commit `97a340d` (master, 2026-12-10), 3,780 of the 3,806 rules in `rules/`,
`rules-emerging-threats/`, `rules-threat-hunting/`, `rules-compliance/` and
`rules-placeholder/` pass `sigmaduck coverage`. I re-ran it for this post:

```text
$ sigmaduck coverage -r .sigmahq/rules -r .sigmahq/rules-emerging-threats \
    -r .sigmahq/rules-threat-hunting -r .sigmahq/rules-compliance -r .sigmahq/rules-placeholder
3780/3806 rules OK (99.32%)
  unsupported  26
  invalid      0
  sql-error    0
reasons:
     26  modifier:expand
```

"OK" is a narrow claim. The rule parsed, compiled, DuckDB's RE2 accepted every regex,
and the SQL ran on a one-row table that has every referenced column. It says nothing
about whether the rule matches the right events. That needs a different test, which
comes further down.

## The missing 0.7% is not the hard part

All 26 failures have the same cause: the `|expand` modifier. It refers to a
placeholder such as `%legtimate_identifiers%` (spelled that way in the SigmaHQ rule),
which stands for a value only your environment knows, like your trusted domain:

```text
$ sigmaduck compile .sigmahq/rules-placeholder/identity/okta/okta_session_impersonation_granted.yml
...: unsupported: modifier:expand (no value for placeholder(s) %legtimate_identifiers% in mapping)
```

sigmaduck supports `|expand` once you put the values under `placeholders:` in a mapping
file. Without them there is nothing correct to generate, so the compiler refuses
instead of guessing. 24 of the 26 are in `rules-placeholder/`, which exists for exactly
this case; the other 2 are in `rules-emerging-threats/`.

The genuinely hard rules are the ones SigmaHQ keeps in `unsupported/`, which its own
converters can't handle. They are not in the 99.3%. More on them in the aggregation
section.

## How a rule becomes SQL

Here is a real SigmaHQ rule, `proc_creation_win_regsvr32_flags_anomaly.yml`:

```yaml
logsource:
    category: process_creation
    product: windows
detection:
    selection:
        Image|endswith: '\regsvr32.exe'
        CommandLine|contains|windash: ' -i:'
    filter_main_flag:
        CommandLine|contains|windash: ' -n '
    condition: selection and not 1 of filter_main_*
```

And the output of `sigmaduck compile -m windows` on it:

```sql
-- Potential Regsvr32 Commandline Flag Anomaly (b236190c-1c61-41e9-84b3-3fe03f6d76b0)
SELECT *
FROM "events"
WHERE (
  (
    coalesce("Channel" ILIKE 'Microsoft-Windows-Sysmon/Operational' ESCAPE '\', FALSE)
    AND coalesce("EventID" ILIKE '1' ESCAPE '\', FALSE)
    AND coalesce("Image" ILIKE '%\\regsvr32.exe' ESCAPE '\', FALSE)
    AND coalesce(regexp_matches("CommandLine", '(?is)(?: \-i\:| \/i\:| –i\:| —i\:| ―i\:)'), FALSE)
    AND NOT (coalesce(regexp_matches("CommandLine", '(?is)(?: \-n | \/n | –n | —n | ―n )'), FALSE))
  )
  OR (
    coalesce("Channel" ILIKE 'Security' ESCAPE '\', FALSE)
    AND coalesce("EventID" ILIKE '4688' ESCAPE '\', FALSE)
    AND coalesce("NewProcessName" ILIKE '%\\regsvr32.exe' ESCAPE '\', FALSE)
    AND coalesce(regexp_matches("CommandLine", '(?is)(?: \-i\:| \/i\:| –i\:| —i\:| ―i\:)'), FALSE)
    AND NOT (coalesce(regexp_matches("CommandLine", '(?is)(?: \-n | \/n | –n | —n | ―n )'), FALSE))
  )
);
```

Each detail in there is a decision.

**`ILIKE ... ESCAPE '\'`.** Sigma matching is case-insensitive, and `*` and `?` are
wildcards. They become `%` and `_`, so any literal `%` or `_` in a rule value has to be
escaped. The backslash in `\regsvr32.exe` is doubled for the same reason. Sigma's own
escaping rules (`\*`, `\?`, `\\`, and a lone backslash being literal) are handled before
that, in `values.py`.

**`coalesce(..., FALSE)` around every item.** In SQL, `NOT (NULL ILIKE 'x')` is NULL, and
a NULL `WHERE` drops the row. Sigma expects `not filter` to match an event that doesn't
have the field at all. Wrapping every detection item makes a missing field a plain
`FALSE`, so `NOT` behaves as Sigma intends.

**Two branches.** In the `windows` mapping, `process_creation` means Sysmon EID 1 *or*
Security 4688. The rule is compiled once per log-source entry and the results are ORed.
The 4688 branch renames `Image` to `NewProcessName`.

**One regex instead of five `ILIKE`s.** `|windash` expands `-i:` into five dash
variants (`-`, `/`, en dash, em dash, horizontal bar), the same set pySigma uses. Two or
more ORed string matches on one column become a single RE2 alternation, capped at 64
alternatives per regex. `(?i)` keeps it case-insensitive. `(?s)` is needed because Sigma
wildcards, which become `.*`, must also match across newlines in a command line.

That last change was the largest single performance gain. On 1M synthetic events with
1,432 runnable SigmaHQ Windows rules, a batch hunt took 326 s with separate `ILIKE`s
and 88 s with merged regexes, with the same 512,802 matches both times. A Hypothesis
test checks that the merged and unmerged SQL agree on values full of LIKE and regex
metacharacters.

Without `--data`, every column is assumed to be VARCHAR, which is why `EventID` is
compared as text above. With `--data logs.parquet` the compiler reads the real schema:
numeric columns get `=`, and a column the data doesn't have folds to `FALSE` and is
reported.

## Values never become SQL text

The SQL above is the readable form. What `hunt` executes has placeholders:

```text
$ sigmaduck compile -m windows --params \
    .sigmahq/rules/windows/process_creation/proc_creation_win_regsvr32_flags_anomaly.yml
...
    AND coalesce("Image" ILIKE ? ESCAPE '\', FALSE)
    AND coalesce(regexp_matches("CommandLine", ?), FALSE)
...
-- params: ["Microsoft-Windows-Sysmon/Operational", "1", "%\\\\regsvr32.exe", ...]
```

Rule values are carried as `Param` objects from the start and bound at execution.
Field names can't be bound, so they are double-quoted with embedded quotes doubled.
Here is a deliberately hostile rule:

```yaml
detection:
  selection:
    'x"; DROP TABLE events; --|contains': "'; DROP TABLE events; --"
  condition: selection
```

```sql
WHERE coalesce("x""; DROP TABLE events; --" ILIKE ? ESCAPE '\', FALSE);
-- params: ["%'; DROP TABLE events; --%"]
```

`tests/test_sql_safety.py` uses Hypothesis to check that arbitrary Unicode literals and
identifiers round-trip through DuckDB, and that arbitrary values only ever match
themselves. It found one real bug early on: on the Linux CI runners, DuckDB's parser
stopped at a NUL inside a quoted string. Executed queries were fine because they bind
parameters; only the human-readable SQL was wrong. NUL is now rendered as `chr(0)`.

## Checking behaviour against SigmaHQ's own samples

SigmaHQ ships real event samples for 474 rules in `regression_data/`: an EVTX file, a
JSON rendering, and the expected number of matches. `scripts/sigmahq_regression.py`
flattens each JSON sample to one row per event, loads it into DuckDB and runs the rule
with the `windows` mapping, so the log-source conditions are tested too:

```text
$ python scripts/sigmahq_regression.py .sigmahq
SigmaHQ regression samples: 474 (rule, sample) tests
  pass                   472
  pass-more-than-expected 2
pass rate of executed tests: 474/474 = 100.0%
```

The 2 "more than expected" cases return 2 matches where `match_count` says 1. I opened
both EVTX files with python-evtx: each sample contains two events that satisfy the
rule. SigmaHQ's own runner treats this as a warning, not an error.

These samples only test positive matches. As an extra check, I ran all 2,671 rules
that apply to the combined 510 sample events against all of them. Every sample was
still matched by its own rule, and there were 487 matches on other rules' samples,
mostly from broad rules such as "Non Interactive PowerShell Process Spawned". I
spot-checked those but did not review all of them. CI runs coverage and the regression
script on every push against the pinned commit.

## Hunting many rules at once

`hunt` puts several rules into one scan. Each batch query has a `WHERE` that is the OR
of the batch's rules, and a hit list with one `CASE WHEN <rule> THEN i END` per rule,
which records which rules matched a row.

**Log-source pre-filter.** 1,098 of the runnable Windows rules are `process_creation`,
and every one of them starts with the same `Channel`/`EventID` test. The compiler now
keeps each rule's log-source condition separate from its body, and `hunt` groups rules
by log source, so a scan checks that condition once per row instead of once per rule.

Measured with
`python benchmarks/bench.py --events 10000000 --rules .sigmahq/rules/windows --repeat 2`
on an Apple M4 (10 cores, 16 GiB, DuckDB 2.0.1), over 10M synthetic Sysmon/Security
events (90 MiB of zstd Parquet generated by the script), 1,432 runnable rules, best of
2 alternating runs:

| run | wall time | matches |
|---|---:|---:|
| `--no-prefilter` | 199.0 s | 5,125,249 |
| pre-filtered (default) | 146.1 s | 5,125,249 |

That is 27% less time with identical matches. Other work was running on the machine
(load average 5 to 9), so the absolute times are rough; both runs saw the same load.
The times include converting every matched row to a Python dict, and the synthetic data
has a small vocabulary, so a few broad rules match millions of events. A test runs
every SigmaHQ Windows rule over 50k generated events and checks that pre-filtered and
unfiltered mode return the same (rule, event) pairs.

**Why wider batches are slower.** I expected 1,000 rules per scan to beat 10. It
doesn't. The `WHERE` gets cheaper per rule as batches widen, but the hit list
re-evaluates every rule of the batch on every row that passed the `WHERE`. Its cost is
roughly rules per scan times rows that matched something in that scan, so one broad
rule makes every other rule in its batch run on its rows.

`benchmarks/batch_width.py` measures this without fetching rows into Python (1M events,
same machine, best of 2, load 7 to 8):

| rules per scan | `CASE WHEN` evaluations | filter only | filter + hit list |
|---:|---:|---:|---:|
| 1 | 0.5 M | 26.1 s | 29.5 s |
| 10 | 4.6 M | 15.4 s | 15.9 s |
| 100 | 40.6 M | 13.2 s | 15.3 s |
| 1,000 | 210.3 M | 11.9 s | 18.9 s |

All four found the same 512,802 hits. The filter alone keeps improving up to 1,000,
and the hit list eats the gain. Between 10 and 100 the total is roughly flat on this
data, so the default stays at 10. Data with fewer broad matches would favour wider
batches, which is why `--batch-size` exists. I did not benchmark any other engine.

## Aggregations, and their limit

Most rules in SigmaHQ's `unsupported/` folder use legacy aggregations:
`condition: selection | count(field) by group > n`. sigmaduck now compiles these to one
`GROUP BY` query each. The example rule in the repo looks for password spraying:

```yaml
detection:
  selection:
    EventID: 4625
  filter_machine_accounts:
    TargetUserName|endswith: '$'
  timeframe: 5m
  condition: selection and not filter_machine_accounts | count(TargetUserName) by IpAddress > 3
```

The core of the generated SQL:

```sql
SELECT
  "__sigmaduck_window" AS window_start,
  "__sigmaduck_window" + to_seconds(300) AS window_end,
  "__sigmaduck_group" AS "IpAddress",
  count(DISTINCT "__sigmaduck_value") AS value,
  count(*) AS event_count
FROM (
  SELECT
    time_bucket(to_seconds(300), <event time as UTC>, TIMESTAMP '1970-01-01 00:00:00') AS "__sigmaduck_window",
    "IpAddress" AS "__sigmaduck_group",
    "TargetUserName" AS "__sigmaduck_value"
  FROM (<the event query>)
)
WHERE "__sigmaduck_window" IS NOT NULL AND "__sigmaduck_group" IS NOT NULL
GROUP BY "__sigmaduck_window", "__sigmaduck_group"
HAVING count(DISTINCT "__sigmaduck_value") > 3
```

`count(field)` is `count(DISTINCT ...)`, because the spec defines it as the number of
different values. On the example data the rule reports one group:

```text
{"rule": {...}, "aggregation": {"condition": "count(TargetUserName) by IpAddress > 3",
 "group": {"IpAddress": "10.20.4.99"}, "window_start": "2026-12-01T09:40:00",
 "window_end": "2026-12-01T09:45:00", "value": 4, "event_count": 5}}
```

Four different accounts, five events. The limitation is in `time_bucket`: **windows are
fixed, not sliding**. `timeframe: 5m` cuts time into 5-minute windows counted from
1970-01-01 00:00 UTC. Three events at 09:04 and three at 09:06 land in different
windows, so `count() > 4` does not fire, although a sliding window would catch it.
pySigma's Splunk backend uses the same kind of window for correlation rules
(`bin _time span=...`), but it is still a gap: attempts that straddle a window boundary
are missed, whether by design or by luck.

With this, 73 of the 87 rules in `unsupported/` run, up from 27. All 46 `count` and
`sum` rules pass. The 14 left are 7 `near` aggregations, 4 conditions that are not
valid Sigma, and 3 multi-document rules.

## Other limitations

- Mappings are the weak spot. There is one built-in mapping, `windows`, for a flat
  layout. For 4688 events only `Image` and `ParentImage` are renamed, so rules on
  Sysmon-only fields like `User` or `IntegrityLevel` won't match 4688. No ECS, OCSF,
  auditd or cloud mappings yet.
- `exists` can't tell a missing field from a null one: in a columnar table both are
  NULL.
- Base64 modifiers match case-sensitively, a deliberate deviation, since base64 is
  case-sensitive.
- No Sigma filters, no pySigma processing pipelines. (Correlation rules were added after
  this post, with sliding windows: see the [README](../../README.md#correlation-rules).)
- There is no differential test against pySigma output yet. Only the positive samples
  check behaviour against SigmaHQ.

## Try it

Python 3.10 or newer:

```sh
git clone https://github.com/amandykovxd/sigmaduck && cd sigmaduck
python3.12 -m venv .venv && . .venv/bin/activate  # any Python 3.10 or newer
pip install -e .

# the bundled examples
sigmaduck hunt -r examples/rules -d examples/data/events.jsonl -m windows -f table
sigmaduck compile -m windows examples/rules/proc_encoded_powershell.yml

# the SigmaHQ numbers from this post
scripts/fetch_sigmahq.sh
sigmaduck coverage -r .sigmahq/rules
python scripts/sigmahq_regression.py .sigmahq
```

Then point it at your own files: `--data` takes globs and can be repeated. If your
layout isn't flat Windows EventData, you'll need a mapping, and that is where I would
most like help. The open issues list ECS, flattened Winlogbeat and auditd mappings, and
a differential test against pySigma.
