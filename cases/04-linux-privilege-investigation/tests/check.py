"""Offline reference checks. Run from any directory with Python 3."""
import json
from pathlib import Path

here = Path(__file__).resolve().parent
fixtures = json.loads((here / 'correlation-tests.json').read_text())
for row in fixtures:
    counts = [sum(0 < s - f <= 600000 for f in row['failures_ms'])
              for s in row['successes_ms']]
    actual = (max(counts, default=0), any(c >= 3 for c in counts))
    expected = (row['max_prior_failures'], row['expected'])
    if actual != expected:
        raise ValueError((row['test_id'], actual, expected))
print(f'{len(fixtures)} reference cases passed')
