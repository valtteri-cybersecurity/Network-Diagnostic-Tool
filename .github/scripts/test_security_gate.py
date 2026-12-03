"""Regression tests for the CI check of required Command Runner results."""

from xml.etree import ElementTree

import pytest

from check_security_tests import check_report

HOSTNAME = "test_real_system_resolution_finds_hostname_in_a_trusted_directory"
MISSING_COMMAND = "test_real_system_resolution_reports_a_missing_command"
MODULE = "unit.infrastructure.test_command_runner_resolution"


def write_report(tmp_path, root_tag, cases):
    root = ElementTree.Element(root_tag)
    suite = root
    if root_tag == "testsuites":
        suite = ElementTree.SubElement(root, "testsuite", errors="0", failures="0", skipped="0")
    for classname, name, outcome in cases:
        case = ElementTree.SubElement(suite, "testcase", classname=classname, name=name)
        if outcome:
            ElementTree.SubElement(case, outcome)
    report = tmp_path / "junit.xml"
    ElementTree.ElementTree(root).write(report, encoding="utf-8")
    return report


@pytest.mark.parametrize("test_root, root_tag", [("tests", "testsuites"), ("installed-tests", "testsuite")])
def test_both_required_results_must_pass(tmp_path, capsys, test_root, root_tag):
    classname = f"{test_root}.{MODULE}"
    report = write_report(tmp_path, root_tag, [
        (classname, MISSING_COMMAND, ""), (classname, HOSTNAME, ""), ("tests.other", "unrelated", "skipped"),
    ])

    assert check_report(report, test_root) == 0
    assert capsys.readouterr().out.count(": passed") == 2


@pytest.mark.parametrize("outcome, status", [
    ("failure", "failed"), ("error", "failed"), ("skipped", "skipped"), ("unknown", "invalid"),
])
@pytest.mark.parametrize("name", [HOSTNAME, MISSING_COMMAND])
def test_nonpassing_required_result_fails_gate(tmp_path, capsys, outcome, status, name):
    classname = f"tests.{MODULE}"
    other = HOSTNAME
    if name == HOSTNAME:
        other = MISSING_COMMAND
    report = write_report(tmp_path, "testsuites", [
        (classname, name, outcome), (classname, other, ""),
    ])

    assert check_report(report, "tests") == 1
    assert f"::{name}: {status}" in capsys.readouterr().out


@pytest.mark.parametrize("root, cases, status", [
    ("testsuites", (), "missing"),
    ("testsuites", (("tests.other", HOSTNAME, ""),), "missing"),
    ("testsuites", ((f"tests.{MODULE}", HOSTNAME, ""), (f"tests.{MODULE}", HOSTNAME, "")), "invalid (duplicate"),
    ("unexpected", (), "Invalid security test report root"),
])
def test_empty_wrong_or_duplicate_results_fail_gate(tmp_path, capsys, root, cases, status):
    report = write_report(tmp_path, root, cases)

    assert check_report(report, "tests") == 1
    assert status in capsys.readouterr().out


@pytest.mark.parametrize("create", [False, True])
def test_missing_or_malformed_report_fails_gate(tmp_path, capsys, create):
    report = tmp_path / "junit.xml"
    if create:
        report.write_text("<testsuites", encoding="utf-8")

    assert check_report(report, "tests") == 1
    assert "Invalid security test report" in capsys.readouterr().out
