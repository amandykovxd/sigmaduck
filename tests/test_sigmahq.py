"""Checks against the pinned SigmaHQ rule set. Skipped unless SIGMAHQ_DIR points to a
checkout made by scripts/fetch_sigmahq.sh (the 'sigmahq' CI job does this)."""

from __future__ import annotations

import os
import sys
from pathlib import Path

import pytest

from sigmaduck.coverage import run_coverage

SIGMAHQ = Path(os.environ.get("SIGMAHQ_DIR", ".sigmahq"))
pytestmark = [pytest.mark.sigmahq, pytest.mark.skipif(not (SIGMAHQ / "rules").is_dir(), reason="SIGMAHQ_DIR not available")]


def test_coverage_of_core_rules() -> None:
    report = run_coverage([SIGMAHQ / "rules"])
    # Measured 100% on the pinned commit; fail loudly if something regresses.
    assert report.percent_ok >= 99.0, report.to_text()
    assert report.count("sql-error") == 0, report.to_text()


def test_regression_samples() -> None:
    sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "scripts"))
    from sigmahq_regression import run  # type: ignore[import-not-found]

    report = run(SIGMAHQ)
    counts = report["counts"]
    assert counts.get("fail", 0) == 0, [r for r in report["results"] if r["outcome"] == "fail"]
    assert counts.get("pass", 0) >= 450
