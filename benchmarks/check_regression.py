#!/usr/bin/env python3
"""Fail when benchstat's CSV comparison shows regressions beyond thresholds.

The input is the output of:
  benchstat -ignore goos,goarch,cpu -alpha 0.05 -format csv baseline.txt current.txt

Thresholds (percent increase over baseline) can be overridden with environment
variables:
  BENCH_MAX_TIME_REGRESSION_PCT   (default 25, sec/op)
  BENCH_MAX_BYTES_REGRESSION_PCT  (default 10, B/op)
  BENCH_MAX_ALLOCS_REGRESSION_PCT (default 10, allocs/op)
"""

import csv
import os
import sys

THRESHOLDS = {
    "sec/op": float(os.environ.get("BENCH_MAX_TIME_REGRESSION_PCT", "25")),
    "B/op": float(os.environ.get("BENCH_MAX_BYTES_REGRESSION_PCT", "10")),
    "allocs/op": float(os.environ.get("BENCH_MAX_ALLOCS_REGRESSION_PCT", "10")),
}


def main() -> int:
    if len(sys.argv) != 2:
        print(f"usage: {sys.argv[0]} comparison.csv", file=sys.stderr)
        return 2

    metric = None
    checked = 0
    regressions = []
    with open(sys.argv[1], newline="", encoding="utf-8") as f:
        for row in csv.reader(f):
            if len(row) < 6:
                continue
            if row[1].strip() in THRESHOLDS:
                metric = row[1].strip()
                continue
            if metric is None:
                continue
            name = row[0].strip()
            if not name or name == "geomean":
                continue
            delta = row[5].strip()
            if delta == "~" or not delta.endswith("%"):
                # Not statistically significant, or missing on one side.
                checked += 1
                continue
            try:
                pct = float(delta.rstrip("%"))
            except ValueError:
                checked += 1
                continue
            checked += 1
            limit = THRESHOLDS[metric]
            if pct > limit:
                regressions.append((name, metric, pct, limit))

    limits = ", ".join(f"{m} +{t:g}%" for m, t in THRESHOLDS.items())
    print(f"Benchmark regression check (thresholds: {limits})")
    if regressions:
        for name, metric, pct, limit in regressions:
            print(f"  REGRESSION {name}: {metric} {pct:+.2f}% exceeds +{limit:g}% threshold")
        print(f"FAIL: {len(regressions)} regression(s) exceeded thresholds")
        return 1
    print(f"PASS: no benchmark regressions exceeded thresholds ({checked} rows checked)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
