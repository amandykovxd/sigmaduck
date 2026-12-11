"""Run SigmaHQ's own regression samples through sigmaduck.

SigmaHQ ships, for many rules, a real event sample (EVTX + a JSON rendering of it)
and the number of matches the rule must produce (``regression_data/**/info.yml``).
This script flattens each JSON sample into one row per event (EventData fields,
plus EventID / Channel / Provider_Name / Computer from System), loads it with DuckDB,
compiles the rule with the built-in ``windows`` mapping -- so log-source conditions
such as ``Channel = Sysmon AND EventID = 1`` are part of the test -- and compares the
match count with the expected one.

Usage: python scripts/sigmahq_regression.py .sigmahq [--json out.json] [--verbose]
"""

from __future__ import annotations

import argparse
import json
import sys
import tempfile
from collections import Counter
from pathlib import Path
from typing import Any

import yaml

from sigmaduck import Compiler, load_mapping, load_rule
from sigmaduck.compiler import LogSourceNotMapped
from sigmaduck.engine import Dataset
from sigmaduck.errors import SigmaDuckError, UnsupportedFeature

RULE_DIRS = ("rules", "rules-emerging-threats", "rules-threat-hunting", "rules-dfir", "rules-compliance", "rules-placeholder")


def iter_json_objects(text: str) -> list[Any]:
    """The samples are one or more concatenated (pretty-printed) JSON objects."""
    dec = json.JSONDecoder()
    out: list[Any] = []
    i = 0
    while True:
        while i < len(text) and text[i].isspace():
            i += 1
        if i >= len(text):
            return out
        obj, i = dec.raw_decode(text, i)
        out.append(obj)


def _text(v: Any) -> Any:
    if isinstance(v, dict):
        if "#text" in v:
            return _text(v["#text"])
        return json.dumps(v, sort_keys=True)
    if isinstance(v, list):
        return "\n".join(str(_text(x)) for x in v)
    return v


def flatten_event(obj: dict[str, Any]) -> dict[str, Any]:
    ev = obj.get("Event", obj)
    system = ev.get("System", {})
    row: dict[str, Any] = {}
    data = ev.get("EventData") or {}
    if not isinstance(data, dict):
        data = {"Data": data}
    for k, v in data.items():
        if k != "#attributes":
            row[k.replace(" ", "")] = _text(v)  # spec: field names with spaces stripped
    user = ev.get("UserData") or {}
    if isinstance(user, dict):
        for inner in user.values():
            if isinstance(inner, dict):
                for k, v in inner.items():
                    if k != "#attributes":
                        row.setdefault(k.replace(" ", ""), _text(v))
    row["EventID"] = _text(system.get("EventID"))
    row["Channel"] = system.get("Channel")
    row["Computer"] = system.get("Computer")
    provider = system.get("Provider", {}).get("#attributes", {})
    row["Provider_Name"] = provider.get("Name")
    return row


def index_rules(root: Path) -> dict[str, Path]:
    idx: dict[str, Path] = {}
    for d in RULE_DIRS:
        for p in (root / d).rglob("*.yml"):
            try:
                doc = yaml.safe_load(p.read_text(encoding="utf-8"))
            except yaml.YAMLError:
                continue
            if isinstance(doc, dict) and doc.get("id"):
                idx[str(doc["id"])] = p
    return idx


def run(root: Path, verbose: bool = False) -> dict[str, Any]:
    mapping = load_mapping("windows")
    rules = index_rules(root)
    results: list[dict[str, Any]] = []
    with tempfile.TemporaryDirectory() as tmp:
        for info_path in sorted((root / "regression_data").rglob("info.yml")):
            info = yaml.safe_load(info_path.read_text(encoding="utf-8"))
            rule_ids = [m["id"] for m in info.get("rule_metadata", [])]
            for test in info.get("regression_tests_info", []):
                if test.get("type") != "evtx":
                    continue  # the json-type tests reuse the same sample with a pySigma pipeline
                expected = int(test.get("match_count", 1))
                sample = root / str(test["path"]).replace(".evtx", ".json")
                for rid in rule_ids:
                    rec: dict[str, Any] = {"rule_id": rid, "sample": str(sample.relative_to(root)), "expected": expected}
                    results.append(rec)
                    if rid not in rules:
                        rec.update(outcome="no-rule-file")
                        continue
                    rec["rule"] = str(rules[rid].relative_to(root))
                    if not sample.exists():
                        rec.update(outcome="no-json-sample")
                        continue
                    rows = [flatten_event(o) for o in iter_json_objects(sample.read_text(encoding="utf-8"))]
                    data = Path(tmp) / f"{rid}.jsonl"
                    data.write_text("".join(json.dumps(r) + "\n" for r in rows), encoding="utf-8")
                    try:
                        rule = load_rule(rules[rid])
                        ds = Dataset([str(data)])
                        compiled = Compiler(mapping, schema=ds).compile(rule)
                        q = compiled.query(ds.view)
                        got = len(ds.con.execute(q.text(), q.params()).fetchall())
                    except LogSourceNotMapped as e:
                        rec.update(outcome="logsource-not-mapped", detail=str(e))
                        continue
                    except UnsupportedFeature as e:
                        rec.update(outcome="unsupported", detail=e.feature)
                        continue
                    except SigmaDuckError as e:
                        rec.update(outcome="error", detail=str(e))
                        continue
                    rec["got"] = got
                    # Upstream's runner treats "more matches than match_count" as a warning, not an error.
                    rec["outcome"] = "pass" if got == expected else ("pass-more-than-expected" if got > expected else "fail")
                    if rec["outcome"] == "fail" and verbose:
                        rec["missing_columns"] = sorted(".".join(p) for p in compiled.missing_columns)
    counts = Counter(r["outcome"] for r in results)
    return {"total": len(results), "counts": dict(counts), "results": results}


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("sigmahq", type=Path, help="SigmaHQ/sigma checkout (see scripts/fetch_sigmahq.sh)")
    ap.add_argument("--json", type=Path, help="write the full per-test result list here")
    ap.add_argument("--verbose", "-v", action="store_true", help="print every non-passing test")
    ap.add_argument("--min-pass", type=float, help="exit 1 if pass%% of executed tests is below this")
    ns = ap.parse_args()
    report = run(ns.sigmahq, ns.verbose)
    c = report["counts"]
    passed = c.get("pass", 0) + c.get("pass-more-than-expected", 0)
    executed = passed + c.get("fail", 0)
    pct = 100.0 * passed / executed if executed else 0.0
    print(f"SigmaHQ regression samples: {report['total']} (rule, sample) tests")
    for k, v in sorted(c.items(), key=lambda kv: -kv[1]):
        print(f"  {k:22s} {v}")
    print(f"pass rate of executed tests: {passed}/{executed} = {pct:.1f}%")
    if ns.verbose:
        for r in report["results"]:
            if r["outcome"] != "pass":  # includes pass-more-than-expected, for manual review
                print(
                    f"  {r['outcome']:20s} {r.get('rule', r['rule_id'])} expected={r['expected']} got={r.get('got')} {r.get('detail', '')} {r.get('missing_columns', '')}"
                )
    if ns.json:
        ns.json.write_text(json.dumps(report, indent=2), encoding="utf-8")
    if ns.min_pass is not None and pct < ns.min_pass:
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
