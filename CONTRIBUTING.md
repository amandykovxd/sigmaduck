# Contributing

Thanks for looking. Bug reports with a rule and a few sample events that show the
wrong result are the most useful contribution.

## Development setup

```sh
python -m venv .venv && . .venv/bin/activate      # Python >= 3.10
pip install -e ".[dev]"
pytest                                            # unit + end-to-end tests
ruff check . && ruff format --check . && mypy     # what CI runs
```

Tests against the real SigmaHQ rule set need the pinned checkout:

```sh
scripts/fetch_sigmahq.sh .sigmahq                 # git fetch of one pinned commit
pytest -m sigmahq                                 # coverage + regression samples
python scripts/sigmahq_regression.py .sigmahq -v  # per-sample details
sigmaduck coverage -r .sigmahq/rules
```

## Ground rules

- Every semantic change needs an end-to-end test in `tests/test_semantics.py` (rule +
  rows + expected matching ids). The `match` fixture runs each case with bound
  parameters, with inlined SQL, and with and without regex merging.
- Generated SQL is pinned by `tests/golden/`. After an intended change run
  `UPDATE_GOLDEN=1 pytest tests/test_golden.py` and include the diff in the PR.
- Never put a rule value into SQL text. Use `Param`.
- `mypy --strict` must stay clean for `src/sigmaduck`.
- Don't put numbers in the README that you haven't measured; say which machine you
  measured on.

## Commit / PR

Small, focused PRs with a description of what changed and how it was checked. CI
(lint, types, tests on 3.10-3.13, SigmaHQ checks) must be green.
