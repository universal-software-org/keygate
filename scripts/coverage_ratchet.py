#!/usr/bin/env python3
"""Fails when a file's Rust line coverage drops below what coverage-ratchet.json records.

  coverage_ratchet.py            check target/llvm-cov/coverage.json (written by scripts/coverage.sh)
  coverage_ratchet.py --update   record raised numbers and new files, forget deleted ones; never lowers a number

Run from the repo root. A drop of up to TOLERANCE points is allowed, since timing in threaded tests moves a few lines.
To accept a real drop, lower that file's number in coverage-ratchet.json by hand and say why in the commit.
Files not recorded yet are listed but never fail the check.
"""
import json
import os
import sys
from pathlib import Path

REPORT = Path("target/llvm-cov/coverage.json")
RATCHET = Path("coverage-ratchet.json")
TOLERANCE = 0.5


def measured(report, root):
    """{file relative to root: percent of lines covered, to one decimal}, leaving out files with no lines"""
    found = {}
    for f in report["data"][0]["files"]:
        lines = f["summary"]["lines"]
        if lines["count"]:
            found[os.path.relpath(f["filename"], root)] = int(1000 * lines["covered"] / lines["count"]) / 10
    return found


def drops(current, recorded):
    """one line for each recorded file now covered more than TOLERANCE points less"""
    for file, was in sorted(recorded.items()):
        now = current.get(file)
        if now is not None and now < was - TOLERANCE:
            yield f"{file}: {now}% of lines covered, recorded {was}%"


def raised(current, recorded):
    """the ratchet after --update: each file's higher number, for files that still exist"""
    return {file: max(now, recorded.get(file, 0.0)) for file, now in sorted(current.items())}


def main():
    mode = sys.argv[1] if len(sys.argv) > 1 else ""
    if mode not in ("", "--update"):
        sys.exit(__doc__)
    if not REPORT.exists():
        sys.exit(f"coverage_ratchet: no {REPORT}; run scripts/coverage.sh first")
    current = measured(json.loads(REPORT.read_text()), os.getcwd())
    recorded = json.loads(RATCHET.read_text()) if RATCHET.exists() else {}
    if mode == "--update":
        RATCHET.write_text(json.dumps(raised(current, recorded), indent=1) + "\n")
        print(f"coverage_ratchet: recorded {len(current)} files in {RATCHET}")
        return 0
    for file in sorted(set(current) - set(recorded)):
        print(f"not recorded yet: {file} ({current[file]}%); run coverage_ratchet.py --update to record it")
    found = list(drops(current, recorded))
    for line in found:
        print(line)
    if found:
        print("Add tests for the lines you changed. If the drop is intended, lower the number in coverage-ratchet.json and say why.")
        return 1
    print(f"coverage_ratchet: no file dropped more than {TOLERANCE} points ({len(recorded)} recorded)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
