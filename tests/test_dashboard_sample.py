"""Guard: the dashboard's offline sample must match a real scan.

The page once showed 12 certificates and a score of 62 while the README said 25
and 73. It also once shipped a `health_history[19]` access against an 8-point
array, which threw at load and left the page blank. These assertions cover both.
"""

import re
from datetime import datetime, timezone
from pathlib import Path

from agents.analyst.runner import analyse, health_score
from agents.scanner.estate_scan import scan_estate

ROOT = Path(__file__).resolve().parent.parent
HTML = (ROOT / "dashboard" / "index.html").read_text(encoding="utf-8")


def sample_block() -> str:
    start = HTML.index("const SAMPLE = {")
    end = HTML.index("};\n/* fix history last point", start)
    return HTML[start:end]


def test_sample_counts_match_a_real_scan():
    result = scan_estate(ROOT / "sandbox")
    certs = result["certificates"] if isinstance(result, dict) else result
    findings = analyse(certs, datetime.now(timezone.utc))
    health = health_score(findings, len(certs))

    block = sample_block()
    assert block.count('{cert_id:"') == len(certs), "sample certificate count drifted"
    assert block.count('{finding_id:"') == len(findings), "sample finding count drifted"

    score = int(re.search(r"health:\{score:(\d+)", block).group(1))
    assert score == health["score"], f"sample score {score} != real {health['score']}"


def test_every_sample_finding_has_an_explanation():
    block = sample_block()
    empty = block.count('explanation:""')
    assert empty == 0, f"{empty} sample findings have no explanation text"


def test_history_index_is_never_hardcoded():
    """A fixed index into health_history caused a blank page once."""
    assert "health_history[19]" not in HTML
    assert "health_history.length - 1" in HTML
