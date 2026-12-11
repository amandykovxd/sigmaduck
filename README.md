# sigmaduck

Compile [Sigma](https://github.com/SigmaHQ/sigma) detection rules to DuckDB SQL and run them over JSONL / Parquet logs.

Status: early. The library (rule loader, condition parser, modifier handling, SQL compiler,
field mappings) works and is tested; the command-line interface and a coverage report against
the SigmaHQ rule set are in progress.

```python
import duckdb
from sigmaduck import Compiler, load_mapping, load_rule
from sigmaduck.engine import Dataset

ds = Dataset(["logs/*.parquet"])
compiled = Compiler(load_mapping("windows"), schema=ds).compile(load_rule("rule.yml"))
q = compiled.query(ds.view)
rows = ds.con.execute(q.text(), q.params()).fetchall()   # values are bound parameters
print(q.inline())                                          # readable SQL with escaped literals
```

License: MIT.
