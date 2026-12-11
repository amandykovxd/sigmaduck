# Security policy

## Reporting a vulnerability

Please report security problems privately through GitHub's
[private vulnerability reporting](https://github.com/amandykovxd/sigmaduck/security/advisories/new)
rather than a public issue. I will acknowledge a report within a week. This is a
one-person project; there is no bug bounty.

## What counts

sigmaduck takes Sigma rules and mapping files as input and turns them into SQL that
DuckDB executes. Rules are often third-party content, so the most important property
is that **a rule cannot change the structure of the generated SQL**:

- Rule values are always passed to DuckDB as bound parameters. The inlined SQL from
  `sigmaduck compile` is for reading; it escapes values but is not what `hunt` runs.
- Field names and mapped column names are quoted as identifiers.
- Data file paths given to `hunt` / `compile --data` are inserted as escaped string
  literals into a `CREATE VIEW` (DuckDB cannot bind parameters there).

A rule or mapping file that gets SQL of its own choosing executed, or reads files it
was not pointed at, is a vulnerability. A rule that is slow (for example a huge
regex) is a robustness bug; please open a normal issue.

Note that DuckDB itself can read local files and, with extensions, remote URLs.
Do not run sigmaduck on untrusted *data paths* supplied by someone else.

## Supported versions

Only the latest commit on `main` gets fixes until the first release.
