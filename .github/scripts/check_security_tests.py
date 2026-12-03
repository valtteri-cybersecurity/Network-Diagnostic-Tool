"""Require one successful JUnit result for each real Command Runner security test."""

import argparse
from pathlib import Path
from xml.etree import ElementTree

REQUIRED_TESTS = (
    "test_real_system_resolution_finds_hostname_in_a_trusted_directory",
    "test_real_system_resolution_reports_a_missing_command",
)
MODULE = "unit.infrastructure.test_command_runner_resolution"


def check_report(report: Path, test_root: str) -> int:
    try:
        root = ElementTree.parse(report).getroot()
    except (OSError, ElementTree.ParseError) as error:
        print(f"Invalid security test report: {error}")
        return 1

    if root.tag == "testsuites":
        cases = root.findall("./testsuite/testcase")
    elif root.tag == "testsuite":
        cases = root.findall("./testcase")
    else:
        print(f"Invalid security test report root: {root.tag}")
        return 1

    classname = f"{test_root}.{MODULE}"
    success = True
    for name in REQUIRED_TESTS:
        matches = []
        for case in cases:
            if case.get("classname") == classname and case.get("name") == name:
                matches.append(case)
        if not matches:
            status = "missing"
        elif len(matches) != 1:
            status = "invalid (duplicate results)"
        else:
            status = _status(matches[0])
        print(f"{classname}::{name}: {status}")
        if status != "passed":
            success = False
    return int(not success)


def _status(case: ElementTree.Element) -> str:
    status = "passed"
    for entry in case:
        if entry.tag in ("error", "failure"):
            return "failed"
        if entry.tag == "skipped":
            status = "skipped"
        elif entry.tag not in ("properties", "system-out", "system-err"):
            return "invalid (unknown result element)"
    return status


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("report", type=Path)
    parser.add_argument("--test-root", choices=("tests", "installed-tests"), default="tests")
    args = parser.parse_args()
    return check_report(args.report, args.test_root)


if __name__ == "__main__":
    raise SystemExit(main())
