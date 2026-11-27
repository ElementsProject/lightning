#!/usr/bin/env python3
"""Rebuild tests/test_durations*.json from pytest JUnit XML report.xml files.

Run this when CI shard balance drifts or after adding/speeding up many tests.

Example (using artifacts from a green CI run):
  gh run download <run-id> -p 'pytest-results-first-integration-*' -D /tmp/fi
  tools/update-test-durations.py tests/test_durations.json /tmp/fi/*/report.xml

  gh run download <run-id> -p 'pytest-results-integration-valgrind-*' -D /tmp/vg
  tools/update-test-durations.py tests/test_durations_valgrind.json /tmp/vg/*/report.xml
"""
import argparse
import json
import os
import sys
import xml.etree.ElementTree as ET


def testcase_nodeid(classname, name):
    parts = [p for p in classname.split(".") if p]
    if parts and parts[0] == "tests":
        parts = parts[1:]
    if not parts:
        return None
    module = f"{parts[0]}.py"
    if len(parts) > 1:
        return f"{module}::{'::'.join(parts[1:])}::{name}"
    return f"{module}::{name}"


def parse_report(path):
    tree = ET.parse(path)
    out = {}
    for tc in tree.getroot().iter("testcase"):
        if tc.find("skipped") is not None:
            continue
        classname = tc.attrib.get("classname", "")
        name = tc.attrib.get("name", "")
        time_s = tc.attrib.get("time")
        if not classname or not name or time_s is None:
            continue
        nodeid = testcase_nodeid(classname, name)
        if not nodeid:
            continue
        dur = round(float(time_s), 2)
        if nodeid not in out or dur > out[nodeid]:
            out[nodeid] = dur
    return out


def main():
    parser = argparse.ArgumentParser(
        description="Update a test_durations JSON file from pytest JUnit XML reports."
    )
    parser.add_argument("output", help="Path to tests/test_durations*.json")
    parser.add_argument("reports", nargs="+", help="JUnit report.xml files")
    parser.add_argument(
        "--replace",
        action="store_true",
        help="Drop existing entries not present in the given reports",
    )
    args = parser.parse_args()

    durations = {}
    if not args.replace and os.path.exists(args.output):
        with open(args.output, "r") as f:
            durations = json.load(f)

    updated = 0
    for report in args.reports:
        parsed = parse_report(report)
        durations.update(parsed)
        updated += len(parsed)

    with open(args.output, "w") as f:
        json.dump(dict(sorted(durations.items())), f, indent=2)
        f.write("\n")

    print(f"Updated {updated} test timings -> {args.output} ({len(durations)} total)",
          file=sys.stderr)


if __name__ == "__main__":
    main()
