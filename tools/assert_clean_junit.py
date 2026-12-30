#!/usr/bin/env python3
"""Fail unless a JUnit XML report has >0 tests and 0 failures, errors and skipped."""
import sys
import xml.etree.ElementTree as ET


def main(path: str) -> int:
    root = ET.parse(path).getroot()
    suites = [root] if root.tag == "testsuite" else root.findall("testsuite")
    tests = sum(int(s.get("tests", 0)) for s in suites)
    bad = {k: sum(int(s.get(k, 0)) for s in suites) for k in ("failures", "errors", "skipped")}
    print(f"{path}: tests={tests} " + " ".join(f"{k}={v}" for k, v in bad.items()))
    return 0 if tests > 0 and not any(bad.values()) else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1]))
